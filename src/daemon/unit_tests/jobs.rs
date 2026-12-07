// SPDX-License-Identifier: Apache-2.0

use std::{
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

use zyri::{Error, ErrorCode, Retryability};
use zyri_ipc::JobState;

use super::{APPLY_JOB_STAGES, JobManager, JobManagerConfig, RuntimeEvent};

fn manager(workers: usize, queue: usize) -> JobManager {
    let manager = JobManager::new(JobManagerConfig {
        worker_count: workers,
        queue_capacity: queue,
        event_capacity: 8,
    });
    manager.start_workers().expect("start job workers");
    manager
}

fn wait_for_state(
    manager: &JobManager,
    id: zyri_ipc::JobId,
    expected: JobState,
) {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if manager.status(id).expect("job status").state == expected {
            return;
        }
        assert!(Instant::now() < deadline, "job did not reach {expected:?}");
        thread::sleep(Duration::from_millis(5));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn job_reports_stages_and_completion() {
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
            "queued", "prepare", "execute", "verify", "finalize", "complete"
        ]
    );
    assert_eq!(completed.attempts, 1);
    assert!(completed.error.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custom_apply_job_reports_declared_stages_and_error() {
    let manager = manager(1, 4);
    let job = manager
        .start_job(2_000, APPLY_JOB_STAGES, |context| {
            context.stage("prepare")?;
            context.stage("execute")?;
            Err(zyri::Error::new(
                ErrorCode::Conflict,
                "injected apply failure",
                zyri::Retryability::Never,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_or_undeclared_stages_are_rejected() {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn job_deadline_terminates_staged_work() {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_job_deadline_is_materialized_on_status() {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wait_wakes_at_job_deadline_not_only_caller_deadline() {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancel_stops_queued_or_running_work() {
    let manager = manager(1, 4);
    let job = manager
        .start_control_job(200, 2_000)
        .expect("start cancellable job");
    wait_for_state(&manager, job.id, JobState::Running);

    let cancelled = manager.cancel(job.id).expect("cancel job");
    assert_eq!(cancelled.state, JobState::Cancelled);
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_job_never_emits_a_later_running_event() {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rollback_failure_upgrades_a_cancelled_job_to_failed() {
    let manager = manager(1, 4);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let job = manager
        .start_job(2_000, &["queued", "execute", "complete"], move |_context| {
            started_tx.send(()).expect("signal started");
            release_rx.recv().expect("wait for cancellation");
            Err(Error::new(
                ErrorCode::StateCorrupt,
                "rollback failed",
                Retryability::AfterExternalChange,
            ))
        })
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bounded_job_queue_rejects_saturation() {
    let manager = manager(1, 1);
    let running = manager.start_control_job(300, 2_000).expect("running job");
    wait_for_state(&manager, running.id, JobState::Running);
    manager.start_control_job(300, 2_000).expect("queued job");

    let error = manager
        .start_control_job(300, 2_000)
        .expect_err("queue must be full");
    assert_eq!(error.code(), ErrorCode::DependencyUnavailable);
    assert!(error.message().contains("saturated"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bounded_event_queue_counts_drops() {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn production_event_sink_receives_stage_and_terminal_results() {
    let manager = manager(1, 8);
    let events = Arc::new(Mutex::new(Vec::<RuntimeEvent>::new()));
    let sink_events = Arc::clone(&events);
    manager.set_event_sink(move |event, generation| {
        assert!(generation > 0);
        sink_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event.clone());
    });
    let job = manager
        .start_control_job(1, 2_000)
        .expect("start event job");
    manager
        .wait(job.id, Duration::from_secs(2))
        .expect("terminal job");
    let events = events
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert!(events.iter().any(|event| event.state == JobState::Running));
    assert!(
        events
            .iter()
            .any(|event| event.state == JobState::Succeeded)
    );
    assert_eq!(manager.counters().2, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_stops_active_workers_and_rejects_new_jobs() {
    let manager = manager(1, 4);
    let job = manager
        .start_control_job(5_000, 30_000)
        .expect("start long job");
    wait_for_state(&manager, job.id, JobState::Running);

    let started = Instant::now();
    manager.shutdown(Duration::from_secs(2)).await;
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(
        manager.status(job.id).expect("cancelled job").state,
        JobState::Cancelled
    );

    let error = manager
        .start_control_job(0, 1_000)
        .expect_err("shutdown must reject new work");
    assert_eq!(error.code(), ErrorCode::DependencyUnavailable);
    assert!(error.message().contains("shutting down"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jobs_queued_before_workers_start_run_after_runtime_starts() {
    let manager = JobManager::new(JobManagerConfig {
        worker_count: 1,
        queue_capacity: 1,
        event_capacity: 1,
    });
    let job = manager
        .start_control_job(0, 1_000)
        .expect("queue job before runtime starts");
    manager.start_workers().expect("start job workers");
    assert_eq!(
        manager
            .wait(job.id, Duration::from_secs(2))
            .expect("job completes")
            .state,
        JobState::Succeeded
    );
}
