// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

#![no_main]

#[path = "../../src/state_machine/login/text.rs"]
mod text;

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    let _ = text::parse_login_text_map(input);
});
