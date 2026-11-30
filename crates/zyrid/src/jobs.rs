//! Bounded control-plane job execution.

use std::{
    collections::BTreeMap,
    sync::{
        Condvar, Mutex, MutexGuard,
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

const JOB_STAGES: [&str; 5] =
    ["queued", "prepare", "execute", "verify", "finalize"];
const DEADLINE_POLL_INTERVAL: Duration = Duration::from_millis(5);
const MAX_CONTROL_JOB_DEADLINE_MS: u64 = 120_000;
const MAX_CONTROL_JOB_STAGE_DELAY_MS: u64 = 5_000;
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

/// Control-plane-only job specification. No kernel work is performed.
#[derive(Debug, Clone)]
struct ControlJobSpec {
    stage_delay: Duration,
    deadline: Duration,
}

#[derive(Debug)]
struct Job {
    spec: ControlJobSpec,
    state: JobState,
    stage: String,
    attempts: u8,
    created_at: Instant,
    updated_at: Instant,
    expires_at: Instant,
    error: Option<Error>,
    cancel: std::sync::Arc<AtomicBool>,
}

impl Job {
    fn details(&self, id: JobId, epoch: Instant) -> JobDetails {
        JobDetails {
            id,
            state: self.state,
            stage: self.stage.clone(),
            stages: JOB_STAGES.iter().map(ToString::to_string).collect(),
            attempts: self.attempts,
            created_at_ms: elapsed_ms(epoch, self.created_at),
            updated_at_ms: elapsed_ms(epoch, self.updated_at),
            deadline_ms: duration_ms(self.spec.deadline),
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

#[derive(Debug, Clone)]
struct Assignment {
    id: JobId,
    spec: ControlJobSpec,
    cancel: std::sync::Arc<AtomicBool>,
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

/// Bounded staged job manager. Jobs are detached from client connections and
/// continue after a client disconnect unless explicitly cancelled.
pub struct JobManager {
    shared: std::sync::Arc<Shared>,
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
                "event capacity must be greater than zero",
            ));
        }
        let (job_sender, job_receiver) =
            mpsc::sync_channel(config.queue_capacity);
        let (event_sender, event_receiver) =
            mpsc::sync_channel(config.event_capacity);
        let shared = std::sync::Arc::new(Shared {
            state: Mutex::new(State::default()),
            changed: Condvar::new(),
            event_sender,
            event_receiver: Mutex::new(event_receiver),
            dropped_events: AtomicU64::new(0),
            shutting_down: AtomicBool::new(false),
            epoch: Instant::now(),
        });
        let receiver = std::sync::Arc::new(Mutex::new(job_receiver));
        let mut workers = Vec::with_capacity(config.worker_count);
        for index in 0..config.worker_count {
            let worker_shared = std::sync::Arc::clone(&shared);
            let receiver = std::sync::Arc::clone(&receiver);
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

    /// Enqueues a staged control job. Queue saturation is returned as a typed
    /// retryable error.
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

        let now = Instant::now();
        let spec = ControlJobSpec {
            stage_delay: Duration::from_millis(stage_delay_ms),
            deadline: Duration::from_millis(job_deadline_ms),
        };
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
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
                spec: spec.clone(),
                state: JobState::Queued,
                stage: JOB_STAGES[0].to_owned(),
                attempts: 0,
                created_at: now,
                updated_at: now,
                expires_at: now + spec.deadline,
                error: None,
                cancel: std::sync::Arc::clone(&cancel),
            };
            let details = job.details(id, self.shared.epoch);
            state.jobs.insert(id, job);
            (id, Assignment { id, spec, cancel }, details)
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
    /// The job remains detached and continues when the wait times out.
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
                job.error = Some(
                    Error::new(
                        ErrorCode::Cancelled,
                        format!("job {id} was cancelled"),
                        Retryability::Never,
                    )
                    .with_context(
                        ErrorContext::default()
                            .with_operation("cancel")
                            .with_job_id(id.to_string()),
                    ),
                );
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

fn worker_loop(shared: &Shared, receiver: &Mutex<Receiver<Assignment>>) {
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

fn run_job(shared: &Shared, assignment: Assignment) {
    if assignment.cancel.load(Ordering::Acquire) {
        return;
    }
    if !begin_job(shared, assignment.id) {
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
        }
        return;
    }

    for stage in JOB_STAGES.iter().skip(1) {
        if !set_stage(shared, assignment.id, stage) {
            return;
        }
        match wait_stage(shared, &assignment) {
            WaitResult::Elapsed => {}
            WaitResult::Cancelled => return,
            WaitResult::TimedOut => {
                finish_job(
                    shared,
                    assignment.id,
                    JobState::TimedOut,
                    Some(timeout_error(assignment.id)),
                );
                return;
            }
            WaitResult::Shutdown => return,
        }
    }

    finish_job(shared, assignment.id, JobState::Succeeded, None);
}

fn begin_job(shared: &Shared, id: JobId) -> bool {
    let mut state = shared.lock_state();
    let Some(job) = state.jobs.get_mut(&id) else {
        return false;
    };
    if job.state != JobState::Queued
        || job.cancel.load(Ordering::Acquire)
        || Instant::now() >= job.expires_at
    {
        return false;
    }
    job.state = JobState::Running;
    job.attempts = 1;
    job.updated_at = Instant::now();
    let event = RuntimeEvent {
        job_id: id,
        state: job.state,
        stage: job.stage.clone(),
    };
    shared.publish(event);
    shared.changed.notify_all();
    true
}

fn set_stage(shared: &Shared, id: JobId, stage: &str) -> bool {
    let mut state = shared.lock_state();
    let Some(job) = state.jobs.get_mut(&id) else {
        return false;
    };
    if job.state != JobState::Running || job.cancel.load(Ordering::Acquire) {
        return false;
    }
    job.stage = stage.to_owned();
    job.updated_at = Instant::now();
    let event = RuntimeEvent {
        job_id: id,
        state: job.state,
        stage: job.stage.clone(),
    };
    shared.publish(event);
    shared.changed.notify_all();
    true
}

enum WaitResult {
    Elapsed,
    Cancelled,
    TimedOut,
    Shutdown,
}

fn wait_stage(shared: &Shared, assignment: &Assignment) -> WaitResult {
    let started = Instant::now();
    while started.elapsed() < assignment.spec.stage_delay {
        if shared.shutting_down.load(Ordering::Acquire) {
            return WaitResult::Shutdown;
        }
        if assignment.cancel.load(Ordering::Acquire) {
            return WaitResult::Cancelled;
        }
        let now = Instant::now();
        {
            let state = shared.lock_state();
            let Some(job) = state.jobs.get(&assignment.id) else {
                return WaitResult::Cancelled;
            };
            if now >= job.expires_at {
                return WaitResult::TimedOut;
            }
        }
        thread::sleep(DEADLINE_POLL_INTERVAL);
    }
    WaitResult::Elapsed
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
    let deadline_event = expire_job(job, id, Instant::now());
    if let Some(event) = deadline_event {
        shared.changed.notify_all();
        drop(state);
        shared.publish(event);
        return;
    }
    if job.state.is_terminal() {
        return;
    }
    job.state = terminal;
    job.stage = match terminal {
        JobState::Succeeded => "complete",
        JobState::TimedOut => "timed_out",
        _ => "failed",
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
        thread,
        time::{Duration, Instant},
    };

    use zyri_model::ErrorCode;
    use zyri_proto::JobState;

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
            ["queued", "prepare", "execute", "verify", "finalize"]
        );
        assert_eq!(completed.attempts, 1);
        assert!(completed.error.is_none());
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
