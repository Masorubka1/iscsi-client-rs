// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use loom::{
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    thread,
};

use crate::status::{ReceiptLog, StatusKind, StatusWindow, Verdict};

#[test]
fn parallel_status_completion_does_not_skip_or_regress_at_wrap() {
    loom::model(|| {
        let ack = Arc::new(AtomicU32::new(u32::MAX));
        let window = Arc::new(StatusWindow::new(ack.clone()));
        let mut log = ReceiptLog::default();
        for sn in [u32::MAX, 0] {
            let Verdict { snack, .. } = log
                .observe(
                    &window,
                    sn,
                    1.into(),
                    StatusKind {
                        numbered: true,
                        ..Default::default()
                    },
                    8,
                )
                .expect("observe");
            assert!(snack.is_none());
        }
        let other = window.clone();
        let later = thread::spawn(move || {
            other.complete(0);
            let seen = other.ack.load(Ordering::SeqCst);
            assert!(seen == u32::MAX || seen <= 1);
        });
        window.complete(u32::MAX);
        assert!(ack.load(Ordering::SeqCst) <= 1);
        later.join().expect("worker");
        assert_eq!(ack.load(Ordering::SeqCst), 1);
    });
}

#[test]
fn duplicate_status_racing_completion_is_discarded() {
    loom::model(|| {
        let window = Arc::new(StatusWindow::new(Arc::new(AtomicU32::new(10))));
        let mut log = ReceiptLog::default();
        let Verdict { snack, .. } = log
            .observe(
                &window,
                11,
                2.into(),
                StatusKind {
                    numbered: true,
                    ..Default::default()
                },
                8,
            )
            .expect("gap");
        assert_eq!(snack.expect("status SNACK").header.beg_run.get(), 10);
        let other = window.clone();
        let worker = thread::spawn(move || other.complete(11));
        let Verdict { deliver, snack } = log
            .observe(
                &window,
                11,
                2.into(),
                StatusKind {
                    numbered: true,
                    ..Default::default()
                },
                8,
            )
            .expect("duplicate");
        assert!(!deliver && snack.is_none());
        assert_eq!(window.ack.load(Ordering::SeqCst), 10);
        log.observe(
            &window,
            10,
            1.into(),
            StatusKind {
                numbered: true,
                ..Default::default()
            },
            8,
        )
        .expect("retransmit");
        window.complete(10);
        worker.join().expect("worker");
        assert_eq!(window.ack.load(Ordering::SeqCst), 12);
    });
}

#[test]
fn stalled_commands_share_one_probe_and_ignore_stale_reply() {
    loom::model(|| {
        let window = Arc::new(StatusWindow::new(Arc::new(AtomicU32::new(1))));
        let other = window.clone();
        let worker = thread::spawn(move || other.start_probe(|| 1.into()));
        let local = window.start_probe(|| 2.into());
        let remote = worker.join().expect("worker");
        assert_ne!(local.is_some(), remote.is_some());
        let winner = local.or(remote).expect("one probe");
        assert!(!window.finish_probe(3.into()));
        assert!(window.finish_probe(winner));
        assert!(window.start_probe(|| 4.into()).is_some());
        assert!(!window.finish_probe(winner));
    });
}

#[test]
fn stale_completion_cannot_advance_a_recycled_slot() {
    loom::model(|| {
        let window = StatusWindow::new(Arc::new(AtomicU32::new(0)));
        let mut log = ReceiptLog::default();
        for sn in [0, 2, 1, 4, 3] {
            log.observe(
                &window,
                sn,
                1.into(),
                StatusKind {
                    numbered: true,
                    ..Default::default()
                },
                8,
            )
            .expect("observe status");
            if sn == 4 {
                window.complete(0);
                window.complete(2);
                continue;
            }
            window.complete(sn);
        }
        assert_eq!(window.ack.load(Ordering::Acquire), 4);
        window.complete(4);
        assert_eq!(window.ack.load(Ordering::Acquire), 5);
    });
}
