// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use loom::{
    sync::{Arc, Mutex, atomic::AtomicU32},
    thread,
};

use crate::{request_token::RequestToken, submission::Submission};

#[test]
fn abort_cannot_cancel_reused_itt() {
    loom::model(|| {
        let original = RequestToken::default();
        let slot = Arc::new(Mutex::new(original.clone()));
        let target = slot.clone();
        let abort = thread::spawn(move || {
            let current = target.lock().expect("route");
            if current.matches(&original) {
                current.abort();
            }
        });
        let replacement = RequestToken::default();
        *slot.lock().expect("route") = replacement.clone();
        abort.join().expect("abort");
        assert!(!replacement.aborted());
    });
}

#[test]
fn cmd_sn_wraps_in_submission_order() {
    loom::model(|| {
        let next = Arc::new(AtomicU32::new(u32::MAX));
        let gate = Arc::new(Mutex::new(()));
        let wire = Arc::new(Mutex::new(Vec::new()));
        let submit = || {
            let next = next.clone();
            let gate = gate.clone();
            let wire = wire.clone();
            thread::spawn(move || {
                let command = Submission::new(gate.lock().expect("gate"), &next);
                thread::yield_now();
                wire.lock().expect("wire").push(command.cmd_sn);
            })
        };
        let a = submit();
        let b = submit();
        a.join().expect("first");
        b.join().expect("second");
        assert_eq!(*wire.lock().expect("wire"), [u32::MAX, 0]);
    });
}

#[test]
fn captured_abort_prevents_token_reuse() {
    loom::model(|| {
        let route = RequestToken::default();
        let receiver = route.clone();
        let task = route.clone();
        let abort = thread::spawn(move || task.abort());
        assert!(!route.reusable());
        abort.join().expect("abort");
        assert!(receiver.aborted());
        assert!(!route.reusable());
    });
}
