// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use crate::client::transport::ReadBuffers;

#[test]
fn recycled_frames_are_empty_and_match_wire_size() {
    let pool = ReadBuffers::default();
    for extra in [0, 4, 8] {
        let mut data = vec![0xa5; 4096 + extra];
        let ptr = data.as_ptr();
        data.truncate(4096);
        pool.put(data);
        assert!(pool.take(8192).is_none());
        let frame = pool.take(4096 + extra).expect("matching frame");
        assert!(frame.is_empty());
        assert_eq!(frame.as_ptr(), ptr);
        assert!(pool.take(4096 + extra).is_none());
    }
}

#[test]
fn recycled_frames_are_bounded_and_adapt_to_a_new_size() {
    let pool = ReadBuffers::default();
    for size in [512, 512 * 1024] {
        pool.put(vec![0; size]);
        assert!(pool.take(size).is_none());
    }
    for _ in 0..32 {
        pool.put(vec![0; 4096]);
    }
    pool.put(vec![0; 65536]);
    assert!(pool.take(65536).is_some());
    assert_eq!(std::iter::from_fn(|| pool.take(4096)).count(), 31);
}

#[test]
fn shared_and_static_segments_are_skipped_without_copying() {
    use bytes::Bytes;

    let pool = ReadBuffers::default();
    let data = Bytes::from(vec![7; 4096]);
    let ptr = data.as_ptr();
    pool.put_segment(data.clone());
    pool.put_segment(Bytes::from_static(&[8; 4096]));
    assert!(pool.take(4096).is_none());
    pool.put_segment(data);
    assert_eq!(pool.take(4096).expect("unique frame").as_ptr(), ptr);
}

#[test]
fn recycled_segment_keeps_padding_and_digest_capacity() {
    use bytes::Bytes;

    let pool = ReadBuffers::default();
    let mut data = Bytes::from(vec![7; 4104]);
    let ptr = data.as_ptr();
    data.truncate(4097);
    pool.put_segment(data);
    assert!(pool.take(4097).is_none());
    let frame = pool.take(4104).expect("padded frame with CRC");
    assert_eq!(frame.as_ptr(), ptr);
    assert!(frame.is_empty());
}
