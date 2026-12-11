// SPDX-License-Identifier: Apache-2.0

use std::sync::{Arc, Mutex};

use crate::{
    ChangeNotify, EventClass, EventId, EventMetadata, EventResource,
    event::{AdmissionPolicy, RootEventId},
};

#[test]
fn root_and_derived_events_keep_causal_ids() {
    let resource = EventResource::Profile("lan".to_owned());
    let root =
        EventMetadata::root(EventId::new(7), resource.clone(), 3, Some(11));
    assert_eq!(root.root_event_id, RootEventId::new(7));
    assert!(root.is_current_for(&resource, 3));
    assert!(!root.is_current_for(&resource, 4));

    let derived =
        root.derived_from(EventId::new(8), resource.clone(), 4, Some(12));
    assert_eq!(derived.root_event_id, root.root_event_id);
    assert_eq!(derived.event_id, EventId::new(8));
    assert!(derived.is_current_for(&resource, 4));
}

#[test]
fn event_classes_have_the_documented_admission_policies() {
    assert_eq!(
        EventClass::Control.admission_policy(),
        AdmissionPolicy::TrySendThenBusy
    );
    assert_eq!(
        EventClass::Observation.admission_policy(),
        AdmissionPolicy::MarkDirtyAndDrop
    );
    assert_eq!(
        EventClass::ProtocolResult.admission_policy(),
        AdmissionPolicy::Backpressure
    );
    assert_eq!(
        EventClass::OperationResult.admission_policy(),
        AdmissionPolicy::Backpressure
    );
    assert_eq!(
        EventClass::Timer.admission_policy(),
        AdmissionPolicy::RetainUntilAccepted
    );
    assert_eq!(
        EventClass::ReconcileHint.admission_policy(),
        AdmissionPolicy::Coalesce
    );
}

#[test]
fn change_notify_invokes_the_latest_revision_callback() {
    let observed = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&observed);
    let notify = ChangeNotify::new(move |revision| {
        sink.lock().unwrap().push(revision);
    });
    notify.notify(4);
    notify.notify(9);
    assert_eq!(*observed.lock().unwrap(), vec![4, 9]);
    assert!(notify.is_configured());
}

#[test]
fn default_change_notify_is_a_no_op() {
    let notify = ChangeNotify::default();
    notify.notify(1);
    assert!(!notify.is_configured());
}
