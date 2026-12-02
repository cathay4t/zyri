// SPDX-License-Identifier: Apache-2.0

//! Bounded detached job execution for control and network operations.

use std::{
    collections::BTreeMap,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Condvar, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use zyri_model::{Error, ErrorCode, ErrorContext, Retryability};
use zyri_proto::{
    EVENT_QUEUE_CAPACITY, JOB_QUEUE_CAPACITY, JobDetails, JobId, JobState,
    JobSummary,
};

/// Stages reported by the control-plane-only diagnostic job.
pub const CONTROL_JOB_STAGES: &[&str] = &[
    "queued", "prepare", "execute", "verify", "finalize", "complete",
];

/// Stages reported by a network apply transaction.
#[cfg(feature = "core-network")]
pub const APPLY_JOB_STAGES: &[&str] = &[
    "queued", "prepare", "execute", "verify", "rollback", "finalize",
    "complete",
];

/// Stages reported by one interactive Wi-Fi connect transaction.
#[cfg(all(feature = "core-network", feature = "wifi"))]
pub const WIFI_CONNECT_JOB_STAGES: &[&str] = &[
    "queued", "prepare", "execute", "verify", "connect", "rollback",
    "finalize", "complete",
];

/// Stages reported by one DHCPv4 lifecycle job.
#[cfg(feature = "core-network")]
pub const DHCP4_JOB_STAGES: &[&str] = &[
    "queued", "prepare", "discover", "request", "restore", "execute", "verify",
    "persist", "finalize", "complete",
];

const DEADLINE_POLL_INTERVAL: Duration = Duration::from_millis(5);
const MAX_CONTROL_JOB_DEADLINE_MS: u64 = 120_000;
const MAX_CONTROL_JOB_STAGE_DELAY_MS: u64 = 5_000;
const MAX_JOB_DEADLINE_MS: u64 = 120_000;
const MAX_RETAINED_JOBS: usize = 256;

/// Capacity and worker-count policy for the job manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobManagerConfig {
    pub worker_count: usize,
    pub queue_capacity: usize,
    pub event_capacity: usize,
}

impl Default for JobManagerConfig {
    fn default() -> Self {
        Self {
            worker_count: 2,
            queue_capacity: JOB_QUEUE_CAPACITY,
            event_capacity: EVENT_QUEUE_CAPACITY,
        }
    }
}

#[derive(Debug)]
struct Job {
    deadline: Duration,
    stages: Vec<String>,
    state: JobState,
    stage: String,
    attempts: u8,
    created_at: Instant,
    updated_at: Instant,
    expires_at: Instant,
    error: Option<Error>,
    cancel: Arc<AtomicBool>,
    worker_done: bool,
}

impl Job {
    fn details(&self, id: JobId, epoch: Instant) -> JobDetails {
        JobDetails {
            id,
            state: self.state,
            stage: self.stage.clone(),
            stages: self.stages.clone(),
            attempts: self.attempts,
            created_at_ms: elapsed_ms(epoch, self.created_at),
            updated_at_ms: elapsed_ms(epoch, self.updated_at),
            deadline_ms: duration_ms(self.deadline),
            error: self.error.clone(),
        }
    }

    fn summary(&self, id: JobId, epoch: Instant) -> JobSummary {
        JobSummary {
            id,
            state: self.state,
            stage: self.stage.clone(),
            created_at_ms: elapsed_ms(epoch, self.created_at),
            updated_at_ms: elapsed_ms(epoch, self.updated_at),
        }
    }
}

type JobTask =
    Box<dyn FnOnce(&JobContext) -> Result<(), Error> + Send + 'static>;

struct Assignment {
    id: JobId,
    task: JobTask,
}

/// Small event emitted when a job changes state or stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeEvent {
    pub job_id: JobId,
    pub state: JobState,
    pub stage: String,
}

#[derive(Debug, Default)]
struct State {
    jobs: BTreeMap<JobId, Job>,
    next_job_id: u64,
}

struct Shared {
    state: Mutex<State>,
    changed: Condvar,
    event_sender: SyncSender<RuntimeEvent>,
    event_receiver: Mutex<Receiver<RuntimeEvent>>,
    dropped_events: AtomicU64,
    shutting_down: AtomicBool,
    epoch: Instant,
}

impl Shared {
    fn lock_state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn publish(&self, event: RuntimeEvent) {
        if self.event_sender.try_send(event).is_err() {
            self.dropped_events.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Bounded detached job manager.
pub struct JobManager {
    shared: Arc<Shared>,
    sender: Option<SyncSender<Assignment>>,
    workers: Vec<JoinHandle<()>>,
    config: JobManagerConfig,
}

impl JobManager {
    /// Creates a manager with bounded job and event channels.
    #[must_use]
    pub fn new(config: JobManagerConfig) -> Self {
        Self::try_new(config).expect("valid bounded job manager configuration")
    }

    /// Creates a manager or returns a typed configuration error.
    pub fn try_new(config: JobManagerConfig) -> Result<Self, Error> {
        if config.worker_count == 0 {
            return Err(invalid_request(
                "job worker count must be greater than zero",
            ));
        }
        if config.queue_capacity == 0 {
            return Err(invalid_request(
                "job queue capacity must be greater than zero",
            ));
        }
        if config.event_capacity == 0 {
            return Err(invalid_request(
                "job event capacity must be greater than zero",
            ));
        }
        let (job_sender, job_receiver) =
            mpsc::sync_channel(config.queue_capacity);
        let (event_sender, event_receiver) =
            mpsc::sync_channel(config.event_capacity);
        let shared = Arc::new(Shared {
            state: Mutex::new(State::default()),
            changed: Condvar::new(),
            event_sender,
            event_receiver: Mutex::new(event_receiver),
            dropped_events: AtomicU64::new(0),
            shutting_down: AtomicBool::new(false),
            epoch: Instant::now(),
        });
        let receiver = Arc::new(Mutex::new(job_receiver));
        let mut workers = Vec::with_capacity(config.worker_count);
        for index in 0..config.worker_count {
            let worker_shared = Arc::clone(&shared);
            let receiver = Arc::clone(&receiver);
            let worker = thread::Builder::new()
                .name(format!("zyrid-job-{index}"))
                .spawn(move || worker_loop(&worker_shared, &receiver));
            match worker {
                Ok(worker) => workers.push(worker),
                Err(error) => {
                    shared.shutting_down.store(true, Ordering::Release);
                    drop(job_sender);
                    for worker in workers {
                        let _ = worker.join();
                    }
                    return Err(Error::from_io(
                        "spawn bounded job worker",
                        &error,
                    ));
                }
            }
        }
        Ok(Self {
            shared,
            sender: Some(job_sender),
            workers,
            config,
        })
    }

    /// Returns configured queue and event capacities.
    #[must_use]
    pub const fn config(&self) -> JobManagerConfig {
        self.config
    }

    /// Enqueues a staged control-plane-only diagnostic job.
    pub fn start_control_job(
        &self,
        stage_delay_ms: u64,
        job_deadline_ms: u64,
    ) -> Result<JobDetails, Error> {
        if stage_delay_ms > MAX_CONTROL_JOB_STAGE_DELAY_MS {
            return Err(invalid_request(format!(
                "control job stage delay must not exceed \
                 {MAX_CONTROL_JOB_STAGE_DELAY_MS} ms"
            )));
        }
        if job_deadline_ms == 0 || job_deadline_ms > MAX_CONTROL_JOB_DEADLINE_MS
        {
            return Err(invalid_request(format!(
                "control job deadline must be between 1 and \
                 {MAX_CONTROL_JOB_DEADLINE_MS} ms"
            )));
        }
        let stage_delay = Duration::from_millis(stage_delay_ms);
        self.start_job(job_deadline_ms, CONTROL_JOB_STAGES, move |context| {
            for stage in CONTROL_JOB_STAGES
                .iter()
                .skip(1)
                .take(CONTROL_JOB_STAGES.len() - 2)
            {
                context.stage(stage)?;
                wait_stage(context, stage_delay)?;
            }
            Ok(())
        })
    }

    /// Enqueues any detached operation with an explicit stage contract.
    pub(crate) fn start_job<F>(
        &self,
        job_deadline_ms: u64,
        stages: &[&str],
        task: F,
    ) -> Result<JobDetails, Error>
    where
        F: FnOnce(&JobContext) -> Result<(), Error> + Send + 'static,
    {
        if job_deadline_ms == 0 || job_deadline_ms > MAX_JOB_DEADLINE_MS {
            return Err(invalid_request(format!(
                "job deadline must be between 1 and {MAX_JOB_DEADLINE_MS} ms"
            )));
        }
        if stages.is_empty() || stages[0] != "queued" {
            return Err(invalid_request("job stages must begin with queued"));
        }
        let mut unique = BTreeMap::new();
        for stage in stages {
            if stage.is_empty() || stage.chars().any(char::is_control) {
                return Err(invalid_request(
                    "job stage names must be non-empty printable text",
                ));
            }
            unique.insert(*stage, ());
        }
        if unique.len() != stages.len() {
            return Err(invalid_request("job stage names must be unique"));
        }

        let now = Instant::now();
        let deadline = Duration::from_millis(job_deadline_ms);
        let cancel = Arc::new(AtomicBool::new(false));
        let (id, assignment, details) = {
            let mut state = self.shared.lock_state();
            if state.jobs.len() >= MAX_RETAINED_JOBS {
                let oldest_terminal =
                    state.jobs.iter().find_map(|(id, job)| {
                        job.state.is_terminal().then_some(*id)
                    });
                if let Some(oldest_terminal) = oldest_terminal {
                    state.jobs.remove(&oldest_terminal);
                } else {
                    return Err(Error::new(
                        ErrorCode::DependencyUnavailable,
                        "job history capacity is saturated",
                        Retryability::AfterDelay,
                    ));
                }
            }
            loop {
                state.next_job_id = state.next_job_id.wrapping_add(1).max(1);
                if !state.jobs.contains_key(&JobId::new(state.next_job_id)) {
                    break;
                }
            }
            let id = JobId::new(state.next_job_id);
            let job = Job {
                deadline,
                stages: stages.iter().map(ToString::to_string).collect(),
                state: JobState::Queued,
                stage: "queued".to_owned(),
                attempts: 0,
                created_at: now,
                updated_at: now,
                expires_at: now + deadline,
                error: None,
                cancel: Arc::clone(&cancel),
                worker_done: false,
            };
            let details = job.details(id, self.shared.epoch);
            state.jobs.insert(id, job);
            (
                id,
                Assignment {
                    id,
                    task: Box::new(task),
                },
                details,
            )
        };

        let sender = self
            .sender
            .as_ref()
            .expect("job manager sender remains available");
        match sender.try_send(assignment) {
            Ok(()) => Ok(details),
            Err(TrySendError::Full(_)) => {
                self.shared.lock_state().jobs.remove(&id);
                Err(Error::new(
                    ErrorCode::DependencyUnavailable,
                    "job queue is saturated",
                    Retryability::AfterDelay,
                )
                .with_context(
                    ErrorContext::default().with_operation("start_job"),
                ))
            }
            Err(TrySendError::Disconnected(_)) => {
                self.shared.lock_state().jobs.remove(&id);
                Err(Error::new(
                    ErrorCode::DependencyUnavailable,
                    "job manager is unavailable",
                    Retryability::AfterDelay,
                ))
            }
        }
    }

    /// Returns all retained jobs in ascending ID order.
    pub fn list(&self) -> Vec<JobSummary> {
        let mut state = self.shared.lock_state();
        let events = expire_jobs(&mut state);
        let jobs = state
            .jobs
            .iter()
            .map(|(id, job)| job.summary(*id, self.shared.epoch))
            .collect();
        if !events.is_empty() {
            self.shared.changed.notify_all();
        }
        drop(state);
        for event in events {
            self.shared.publish(event);
        }
        jobs
    }

    /// Returns detailed status for one job.
    pub fn status(&self, id: JobId) -> Result<JobDetails, Error> {
        let mut state = self.shared.lock_state();
        let Some(job) = state.jobs.get_mut(&id) else {
            return Err(job_not_found(id));
        };
        let event = expire_job(job, id, Instant::now());
        let details = job.details(id, self.shared.epoch);
        if event.is_some() {
            self.shared.changed.notify_all();
        }
        drop(state);
        if let Some(event) = event {
            self.shared.publish(event);
        }
        Ok(details)
    }

    /// Waits until a job is terminal or the caller's wait deadline expires.
    pub fn wait(
        &self,
        id: JobId,
        timeout: Duration,
    ) -> Result<JobDetails, Error> {
        let wait_deadline = Instant::now() + timeout;
        let mut state = self.shared.lock_state();
        loop {
            let now = Instant::now();
            let job =
                state.jobs.get_mut(&id).ok_or_else(|| job_not_found(id))?;
            let event = expire_job(job, id, now);
            if job.state.is_terminal() {
                let details = job.details(id, self.shared.epoch);
                if event.is_some() {
                    self.shared.changed.notify_all();
                }
                drop(state);
                if let Some(event) = event {
                    self.shared.publish(event);
                }
                return Ok(details);
            }
            if now >= wait_deadline {
                return Err(Error::new(
                    ErrorCode::Timeout,
                    format!("waiting for job {id} exceeded its deadline"),
                    Retryability::AfterDelay,
                )
                .with_context(
                    ErrorContext::default()
                        .with_operation("wait_for_job")
                        .with_job_id(id.to_string()),
                ));
            }
            let until_caller_deadline =
                wait_deadline.saturating_duration_since(now);
            let until_job_deadline =
                job.expires_at.saturating_duration_since(now);
            let wake_after = until_caller_deadline.min(until_job_deadline);
            let (next_state, _) = self
                .shared
                .changed
                .wait_timeout(state, wake_after)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state = next_state;
        }
    }

    /// Waits until the worker that owns a job has stopped executing it.
    ///
    /// Cancellation marks a job terminal immediately; this method closes the
    /// additional gap before shutdown cleanup can safely reuse its resources.
    #[cfg(feature = "core-network")]
    pub(crate) fn wait_worker(
        &self,
        id: JobId,
        timeout: Duration,
    ) -> Result<(), Error> {
        let wait_deadline = Instant::now() + timeout;
        let mut state = self.shared.lock_state();
        loop {
            let job = state.jobs.get(&id).ok_or_else(|| job_not_found(id))?;
            if job.worker_done {
                return Ok(());
            }
            let now = Instant::now();
            if now >= wait_deadline {
                return Err(Error::new(
                    ErrorCode::Timeout,
                    format!(
                        "waiting for job {id} worker exceeded its deadline"
                    ),
                    Retryability::AfterDelay,
                ));
            }
            let (next_state, _) = self
                .shared
                .changed
                .wait_timeout(
                    state,
                    wait_deadline.saturating_duration_since(now),
                )
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state = next_state;
        }
    }

    /// Explicitly cancels a queued or running job. Cancellation is idempotent.
    pub fn cancel(&self, id: JobId) -> Result<JobDetails, Error> {
        let mut state = self.shared.lock_state();
        let job = state.jobs.get_mut(&id).ok_or_else(|| job_not_found(id))?;
        let event = expire_job(job, id, Instant::now());
        if let Some(event) = event {
            self.shared.changed.notify_all();
            self.shared.publish(event);
        }
        match job.state {
            JobState::Succeeded | JobState::Failed | JobState::TimedOut => {
                Err(Error::new(
                    ErrorCode::Conflict,
                    format!(
                        "job {id} is already terminal in state {:?}",
                        job.state
                    ),
                    Retryability::Never,
                )
                .with_context(
                    ErrorContext::default()
                        .with_operation("cancel")
                        .with_job_id(id.to_string()),
                ))
            }
            JobState::Cancelled => Ok(job.details(id, self.shared.epoch)),
            JobState::Queued | JobState::Running => {
                job.cancel.store(true, Ordering::Release);
                job.state = JobState::Cancelled;
                job.stage = "cancelled".to_owned();
                job.updated_at = Instant::now();
                job.error = Some(cancelled_error(id, "cancel"));
                let details = job.details(id, self.shared.epoch);
                self.shared.changed.notify_all();
                self.shared.publish(RuntimeEvent {
                    job_id: id,
                    state: JobState::Cancelled,
                    stage: "cancelled".to_owned(),
                });
                Ok(details)
            }
        }
    }

    /// Removes and returns currently queued runtime events.
    pub fn take_events(&self) -> Vec<RuntimeEvent> {
        let receiver = self
            .shared
            .event_receiver
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut events = Vec::new();
        loop {
            match receiver.try_recv() {
                Ok(event) => events.push(event),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => {
                    return events;
                }
            }
        }
    }

    /// Returns aggregate job and running-job counts plus dropped event count.
    pub fn counters(&self) -> (usize, usize, u64) {
        let jobs = self.list();
        let running_count = jobs
            .iter()
            .filter(|job| job.state == JobState::Running)
            .count();
        let job_count = jobs.len();
        (
            job_count,
            running_count,
            self.shared.dropped_events.load(Ordering::Relaxed),
        )
    }
}

/// Runtime context passed to one detached job task.
pub struct JobContext {
    shared: Arc<Shared>,
    id: JobId,
    deadline: Instant,
    cancel: Arc<AtomicBool>,
}

impl JobContext {
    /// Returns the job identifier.
    #[must_use]
    #[cfg_attr(not(feature = "core-network"), allow(dead_code))]
    pub const fn id(&self) -> JobId {
        self.id
    }

    /// Returns the absolute job deadline.
    #[must_use]
    #[cfg_attr(not(feature = "core-network"), allow(dead_code))]
    pub const fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Changes the current stage.
    pub fn stage(&self, stage: &str) -> Result<(), Error> {
        self.check_active("stage")?;
        let mut state = self.shared.lock_state();
        let Some(job) = state.jobs.get_mut(&self.id) else {
            return Err(cancelled_error(self.id, "stage"));
        };
        if job.state != JobState::Running || self.cancel.load(Ordering::Acquire)
        {
            return Err(cancelled_error(self.id, "stage"));
        }
        if !job.stages.iter().any(|declared| declared == stage) {
            return Err(invalid_request(format!(
                "job {} does not declare stage {stage:?}",
                self.id
            )));
        }
        job.stage = stage.to_owned();
        job.updated_at = Instant::now();
        let event = RuntimeEvent {
            job_id: self.id,
            state: job.state,
            stage: stage.to_owned(),
        };
        self.shared.changed.notify_all();
        drop(state);
        self.shared.publish(event);
        Ok(())
    }

    /// Returns whether cancellation was requested.
    #[must_use]
    #[cfg_attr(not(feature = "core-network"), allow(dead_code))]
    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
            || self.shared.shutting_down.load(Ordering::Acquire)
    }

    /// Returns a typed error if cancellation or the deadline stopped the job.
    pub fn check_active(&self, operation: &str) -> Result<(), Error> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(cancelled_error(self.id, operation));
        }
        if self.shared.shutting_down.load(Ordering::Acquire) {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "daemon shutdown interrupted the job",
                Retryability::AfterExternalChange,
            )
            .with_context(
                ErrorContext::default()
                    .with_operation(operation)
                    .with_job_id(self.id.to_string()),
            ));
        }
        if Instant::now() >= self.deadline {
            return Err(timeout_error(self.id));
        }
        Ok(())
    }
}

impl Drop for JobManager {
    fn drop(&mut self) {
        self.shared.shutting_down.store(true, Ordering::Release);
        self.shared.changed.notify_all();
        self.sender.take();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

fn worker_loop(shared: &Arc<Shared>, receiver: &Mutex<Receiver<Assignment>>) {
    loop {
        let assignment = {
            let receiver = receiver
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            receiver.recv()
        };
        let Ok(assignment) = assignment else {
            return;
        };
        if shared.shutting_down.load(Ordering::Acquire) {
            return;
        }
        run_job(shared, assignment);
    }
}

fn run_job(shared: &Arc<Shared>, assignment: Assignment) {
    let cancel = begin_job(shared, assignment.id);
    let Some(cancel) = cancel else {
        let expired = {
            let state = shared.lock_state();
            state.jobs.get(&assignment.id).is_some_and(|job| {
                job.state == JobState::Queued
                    && Instant::now() >= job.expires_at
            })
        };
        if expired {
            finish_job(
                shared,
                assignment.id,
                JobState::TimedOut,
                Some(timeout_error(assignment.id)),
            );
        } else {
            mark_worker_done(shared, assignment.id);
        }
        return;
    };
    let deadline = {
        let state = shared.lock_state();
        state
            .jobs
            .get(&assignment.id)
            .map_or(Instant::now(), |job| job.expires_at)
    };
    let context = JobContext {
        shared: Arc::clone(shared),
        id: assignment.id,
        deadline,
        cancel,
    };
    let result = catch_unwind(AssertUnwindSafe(|| (assignment.task)(&context)));
    let (state, error) = match result {
        Ok(Ok(())) => (JobState::Succeeded, None),
        Ok(Err(error)) => (terminal_state_for_error(error.code()), Some(error)),
        Err(_) => (
            JobState::Failed,
            Some(Error::new(
                ErrorCode::Internal,
                "job task panicked",
                Retryability::Never,
            )),
        ),
    };
    finish_job(shared, assignment.id, state, error);
}

fn begin_job(shared: &Shared, id: JobId) -> Option<Arc<AtomicBool>> {
    let mut state = shared.lock_state();
    let job = state.jobs.get_mut(&id)?;
    if job.state != JobState::Queued
        || job.cancel.load(Ordering::Acquire)
        || Instant::now() >= job.expires_at
    {
        return None;
    }
    job.state = JobState::Running;
    job.attempts = 1;
    job.updated_at = Instant::now();
    let event = RuntimeEvent {
        job_id: id,
        state: job.state,
        stage: job.stage.clone(),
    };
    let cancel = Arc::clone(&job.cancel);
    shared.publish(event);
    shared.changed.notify_all();
    Some(cancel)
}

fn wait_stage(context: &JobContext, duration: Duration) -> Result<(), Error> {
    let started = Instant::now();
    while started.elapsed() < duration {
        context.check_active("execute")?;
        thread::sleep(DEADLINE_POLL_INTERVAL);
    }
    Ok(())
}

fn finish_job(
    shared: &Shared,
    id: JobId,
    terminal: JobState,
    error: Option<Error>,
) {
    let mut state = shared.lock_state();
    let Some(job) = state.jobs.get_mut(&id) else {
        return;
    };
    job.worker_done = true;
    let deadline_event = expire_job(job, id, Instant::now());
    if let Some(event) = deadline_event {
        shared.changed.notify_all();
        drop(state);
        shared.publish(event);
        return;
    }
    if job.state.is_terminal() {
        if terminal == JobState::Failed
            && error
                .as_ref()
                .is_some_and(|error| error.code() == ErrorCode::StateCorrupt)
            && job.state != JobState::Failed
        {
            job.state = JobState::Failed;
            job.stage = "rollback_failed".to_owned();
            job.updated_at = Instant::now();
            job.error = error;
            let event = RuntimeEvent {
                job_id: id,
                state: job.state,
                stage: job.stage.clone(),
            };
            shared.changed.notify_all();
            drop(state);
            shared.publish(event);
        }
        shared.changed.notify_all();
        return;
    }
    job.state = terminal;
    job.stage = match terminal {
        JobState::Succeeded => "complete",
        JobState::TimedOut => "timed_out",
        JobState::Cancelled => "cancelled",
        JobState::Failed => "failed",
        JobState::Queued | JobState::Running => "failed",
    }
    .to_owned();
    job.updated_at = Instant::now();
    job.error = error;
    let event = RuntimeEvent {
        job_id: id,
        state: job.state,
        stage: job.stage.clone(),
    };
    shared.changed.notify_all();
    drop(state);
    shared.publish(event);
}

fn mark_worker_done(shared: &Shared, id: JobId) {
    let mut state = shared.lock_state();
    if let Some(job) = state.jobs.get_mut(&id) {
        job.worker_done = true;
        shared.changed.notify_all();
    }
}

fn terminal_state_for_error(code: ErrorCode) -> JobState {
    match code {
        ErrorCode::Cancelled => JobState::Cancelled,
        ErrorCode::Timeout => JobState::TimedOut,
        _ => JobState::Failed,
    }
}

fn expire_jobs(state: &mut State) -> Vec<RuntimeEvent> {
    let now = Instant::now();
    state
        .jobs
        .iter_mut()
        .filter_map(|(id, job)| expire_job(job, *id, now))
        .collect()
}

fn expire_job(job: &mut Job, id: JobId, now: Instant) -> Option<RuntimeEvent> {
    if job.state.is_terminal() || now < job.expires_at {
        return None;
    }
    job.cancel.store(true, Ordering::Release);
    job.state = JobState::TimedOut;
    job.stage = "timed_out".to_owned();
    job.updated_at = now;
    job.error = Some(timeout_error(id));
    Some(RuntimeEvent {
        job_id: id,
        state: job.state,
        stage: job.stage.clone(),
    })
}

fn timeout_error(id: JobId) -> Error {
    Error::new(
        ErrorCode::Timeout,
        format!("job {id} exceeded its deadline"),
        Retryability::AfterDelay,
    )
    .with_context(
        ErrorContext::default()
            .with_operation("execute_job")
            .with_job_id(id.to_string()),
    )
}

fn cancelled_error(id: JobId, operation: &str) -> Error {
    Error::new(
        ErrorCode::Cancelled,
        format!("job {id} was cancelled"),
        Retryability::Never,
    )
    .with_context(
        ErrorContext::default()
            .with_operation(operation)
            .with_job_id(id.to_string()),
    )
}

fn job_not_found(id: JobId) -> Error {
    Error::new(
        ErrorCode::NotFound,
        format!("job {id} does not exist"),
        Retryability::Never,
    )
    .with_context(
        ErrorContext::default()
            .with_operation("job_status")
            .with_job_id(id.to_string()),
    )
}

fn invalid_request(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

fn elapsed_ms(epoch: Instant, instant: Instant) -> u64 {
    duration_ms(instant.saturating_duration_since(epoch))
}

fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::{
        sync::mpsc,
        thread,
        time::{Duration, Instant},
    };

    use zyri_model::{Error, ErrorCode, Retryability};
    use zyri_proto::JobState;

    #[cfg(feature = "core-network")]
    use super::APPLY_JOB_STAGES;
    use super::{JobManager, JobManagerConfig};

    fn manager(workers: usize, queue: usize) -> JobManager {
        JobManager::new(JobManagerConfig {
            worker_count: workers,
            queue_capacity: queue,
            event_capacity: 8,
        })
    }

    fn wait_for_state(
        manager: &JobManager,
        id: zyri_proto::JobId,
        expected: JobState,
    ) {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if manager.status(id).expect("job status").state == expected {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "job did not reach {expected:?}"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn job_reports_stages_and_completion() {
        let manager = manager(1, 4);
        let job = manager.start_control_job(1, 2_000).expect("start job");
        let completed = manager
            .wait(job.id, Duration::from_secs(2))
            .expect("complete");

        assert_eq!(completed.state, JobState::Succeeded);
        assert_eq!(completed.stage, "complete");
        assert_eq!(
            completed.stages,
            [
                "queued", "prepare", "execute", "verify", "finalize",
                "complete"
            ]
        );
        assert_eq!(completed.attempts, 1);
        assert!(completed.error.is_none());
    }

    #[test]
    #[cfg(feature = "core-network")]
    fn custom_apply_job_reports_declared_stages_and_error() {
        let manager = manager(1, 4);
        let job = manager
            .start_job(2_000, APPLY_JOB_STAGES, |context| {
                context.stage("prepare")?;
                context.stage("execute")?;
                Err(zyri_model::Error::new(
                    ErrorCode::Conflict,
                    "injected apply failure",
                    zyri_model::Retryability::Never,
                ))
            })
            .expect("start apply job");
        let completed = manager
            .wait(job.id, Duration::from_secs(2))
            .expect("terminal");
        assert_eq!(completed.state, JobState::Failed);
        assert_eq!(completed.stage, "failed");
        assert_eq!(
            completed.error.expect("apply error").code(),
            ErrorCode::Conflict
        );
        assert!(completed.stages.contains(&"rollback".to_owned()));
    }

    #[test]
    fn zero_capacities_are_rejected_without_panicking() {
        for config in [
            JobManagerConfig {
                worker_count: 0,
                queue_capacity: 1,
                event_capacity: 1,
            },
            JobManagerConfig {
                worker_count: 1,
                queue_capacity: 0,
                event_capacity: 1,
            },
            JobManagerConfig {
                worker_count: 1,
                queue_capacity: 1,
                event_capacity: 0,
            },
        ] {
            let error = match JobManager::try_new(config) {
                Ok(_) => panic!("invalid config was accepted"),
                Err(error) => error,
            };
            assert_eq!(error.code(), ErrorCode::InvalidRequest);
        }
    }

    #[test]
    fn duplicate_or_undeclared_stages_are_rejected() {
        let manager = manager(1, 4);
        let error = manager
            .start_job(2_000, &["queued", "queued"], |_| Ok(()))
            .expect_err("duplicate stages");
        assert_eq!(error.code(), ErrorCode::InvalidRequest);

        let job = manager
            .start_job(2_000, &["queued", "complete"], |context| {
                context.stage("missing")
            })
            .expect("job");
        let completed = manager
            .wait(job.id, Duration::from_secs(2))
            .expect("terminal");
        assert_eq!(completed.state, JobState::Failed);
        assert_eq!(
            completed.error.expect("stage error").code(),
            ErrorCode::InvalidRequest
        );
    }

    #[test]
    fn job_deadline_terminates_staged_work() {
        let manager = manager(1, 4);
        let job = manager
            .start_control_job(50, 20)
            .expect("start deadline job");
        let completed = manager
            .wait(job.id, Duration::from_secs(2))
            .expect("terminal job");

        assert_eq!(completed.state, JobState::TimedOut);
        assert_eq!(
            completed.error.expect("timeout error").code(),
            ErrorCode::Timeout
        );
    }

    #[test]
    fn queued_job_deadline_is_materialized_on_status() {
        let manager = manager(1, 4);
        let blocker = manager
            .start_control_job(100, 2_000)
            .expect("start blocking job");
        wait_for_state(&manager, blocker.id, JobState::Running);
        let queued = manager
            .start_control_job(0, 20)
            .expect("start short queued job");

        thread::sleep(Duration::from_millis(40));
        let queued = manager.status(queued.id).expect("queued job status");
        assert_eq!(queued.state, JobState::TimedOut);
        assert_eq!(
            queued.error.expect("timeout error").code(),
            ErrorCode::Timeout
        );
    }

    #[test]
    fn wait_wakes_at_job_deadline_not_only_caller_deadline() {
        let manager = manager(1, 4);
        let blocker = manager
            .start_control_job(200, 2_000)
            .expect("start blocking job");
        wait_for_state(&manager, blocker.id, JobState::Running);
        let queued = manager
            .start_control_job(0, 20)
            .expect("start short queued job");

        let started = Instant::now();
        let queued = manager
            .wait(queued.id, Duration::from_secs(1))
            .expect("job deadline should win over caller deadline");
        assert_eq!(queued.state, JobState::TimedOut);
        assert!(started.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn cancel_stops_queued_or_running_work() {
        let manager = manager(1, 4);
        let job = manager
            .start_control_job(200, 2_000)
            .expect("start cancellable job");
        wait_for_state(&manager, job.id, JobState::Running);

        let cancelled = manager.cancel(job.id).expect("cancel job");
        assert_eq!(cancelled.state, JobState::Cancelled);
        #[cfg(feature = "core-network")]
        manager
            .wait_worker(job.id, Duration::from_secs(1))
            .expect("worker stopped");
        assert_eq!(
            manager.cancel(job.id).expect("idempotent cancel").state,
            JobState::Cancelled
        );
        thread::sleep(Duration::from_millis(30));
        assert_eq!(
            manager.status(job.id).expect("job status").state,
            JobState::Cancelled
        );
    }

    #[test]
    fn cancelled_job_never_emits_a_later_running_event() {
        let manager = manager(1, 4);
        let job = manager
            .start_control_job(200, 2_000)
            .expect("start cancellable job");
        wait_for_state(&manager, job.id, JobState::Running);
        manager.cancel(job.id).expect("cancel job");

        let events = manager.take_events();
        let cancelled = events
            .iter()
            .rposition(|event| event.state == JobState::Cancelled)
            .expect("cancelled event");
        assert!(
            events[cancelled + 1..]
                .iter()
                .all(|event| event.state != JobState::Running)
        );
    }

    #[test]
    fn rollback_failure_upgrades_a_cancelled_job_to_failed() {
        let manager = manager(1, 4);
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let job = manager
            .start_job(
                2_000,
                &["queued", "execute", "complete"],
                move |_context| {
                    started_tx.send(()).expect("signal started");
                    release_rx.recv().expect("wait for cancellation");
                    Err(Error::new(
                        ErrorCode::StateCorrupt,
                        "rollback failed",
                        Retryability::AfterExternalChange,
                    ))
                },
            )
            .expect("start job");
        started_rx.recv().expect("job started");
        manager.cancel(job.id).expect("cancel job");
        release_tx.send(()).expect("release job");

        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let job = manager.status(job.id).expect("job status");
            if job.state == JobState::Failed {
                assert_eq!(job.stage, "rollback_failed");
                assert_eq!(
                    job.error.expect("rollback error").code(),
                    ErrorCode::StateCorrupt
                );
                return;
            }
            assert!(
                Instant::now() < deadline,
                "rollback failure did not upgrade job state"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn bounded_job_queue_rejects_saturation() {
        let manager = manager(1, 1);
        let running =
            manager.start_control_job(300, 2_000).expect("running job");
        wait_for_state(&manager, running.id, JobState::Running);
        manager.start_control_job(300, 2_000).expect("queued job");

        let error = manager
            .start_control_job(300, 2_000)
            .expect_err("queue must be full");
        assert_eq!(error.code(), ErrorCode::DependencyUnavailable);
        assert!(error.message().contains("saturated"));
    }

    #[test]
    fn bounded_event_queue_counts_drops() {
        let manager = manager(4, 8);
        for _ in 0..32 {
            let job = manager
                .start_control_job(1, 2_000)
                .expect("start event job");
            manager
                .wait(job.id, Duration::from_secs(2))
                .expect("terminal job");
        }
        let (_, _, dropped) = manager.counters();
        assert!(dropped > 0, "event channel should record saturation");
        assert!(
            !manager.take_events().is_empty(),
            "status counters must not consume queued events"
        );
    }
}
