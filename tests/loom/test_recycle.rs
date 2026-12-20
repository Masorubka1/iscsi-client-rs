// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use loom::{sync::Arc, thread};

use crate::recycle::RecyclePool;

#[test]
fn only_one_request_takes_a_queue() {
    loom::model(|| {
        let pool = Arc::new(RecyclePool::<_, 1>::default());
        pool.put(1, Box::new(17));
        let other = pool.clone();
        let worker = thread::spawn(move || other.take(1));
        let first = pool.take(1);
        let second = worker.join().expect("consumer");
        assert_ne!(first.is_some(), second.is_some());
        assert_eq!(first.or(second).as_deref(), Some(&17));
        assert!(pool.take(1).is_none());
    });
}

#[test]
fn replacing_a_frame_preserves_size_and_ownership() {
    loom::model(|| {
        let pool = Arc::new(RecyclePool::<_, 1>::default());
        pool.put(4096, Box::new(4096));
        let other = pool.clone();
        let worker = thread::spawn(move || other.put(8192, Box::new(8192)));
        if let Some(frame) = pool.take(4096) {
            assert_eq!(*frame, 4096);
        }
        worker.join().expect("producer");
        assert!(pool.take(4096).is_none());
        if let Some(frame) = pool.take(8192) {
            assert_eq!(*frame, 8192);
        }
    });
}

#[test]
fn racing_returns_do_not_overwrite_a_live_value() {
    loom::model(|| {
        let pool = Arc::new(RecyclePool::<_, 1>::default());
        let other = pool.clone();
        let worker = thread::spawn(move || other.put(1, Box::new(1)));
        pool.put(1, Box::new(2));
        worker.join().expect("producer");
        assert!(matches!(pool.take(1).as_deref(), Some(1 | 2)));
        assert!(pool.take(1).is_none());
    });
}
