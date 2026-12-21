// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

use std::collections::HashMap;

use once_cell::race::OnceBox;

use crate::models::data::asc_ascq_gen::ASC_ASCQ;

/// Represents an entry in the ASC/ASCQ table.
pub struct Entry {
    pub(super) code: usize,
    pub(super) desc: &'static str,
}

impl Entry {
    /// Looks up the description for a given ASC/ASCQ code.
    #[inline]
    pub fn lookup(asc: u8, ascq: u8) -> Option<&'static str> {
        ASC_ASCQ_MAP
            .get_or_init(|| Box::new(build_map()))
            .get(&u16::from_be_bytes([asc, ascq]))
            .copied()
    }
}

/// `(ASC << 8) | ASCQ` to description. The generated table can list several
/// descriptions for one code; the shortest one wins.
static ASC_ASCQ_MAP: OnceBox<HashMap<u16, &'static str>> = OnceBox::new();

fn build_map() -> HashMap<u16, &'static str> {
    let mut map: HashMap<u16, &'static str> = HashMap::with_capacity(ASC_ASCQ.len());
    for entry in ASC_ASCQ {
        map.entry(entry.code as u16)
            .and_modify(|desc| {
                if entry.desc.len() < desc.len() {
                    *desc = entry.desc;
                }
            })
            .or_insert(entry.desc);
    }
    map
}
