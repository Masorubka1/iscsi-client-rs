// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2012-2025 Andrei Maltsev

//! Buffer-based compatibility API for iscsi-client-rs.

pub mod read {
    use crate::scsi_cdb::{Read10, Read16};

    pub fn build_read10(
        cdb: &mut [u8; 16],
        lba: u32,
        blocks: u16,
        flags: u8,
        control: u8,
    ) {
        *cdb = Read10::new(lba, blocks)
            .flags(flags)
            .control(control)
            .build();
    }
    pub fn build_read16(
        cdb: &mut [u8; 16],
        lba: u64,
        blocks: u32,
        flags: u8,
        control: u8,
    ) {
        *cdb = Read16::new(lba, blocks)
            .flags(flags)
            .control(control)
            .build();
    }
}

pub mod write {
    use crate::scsi_cdb::{Write10, Write16};

    pub fn build_write10(
        cdb: &mut [u8; 16],
        lba: u32,
        blocks: u16,
        flags: u8,
        control: u8,
    ) {
        *cdb = Write10::new(lba, blocks)
            .flags(flags)
            .control(control)
            .build();
    }
    pub fn build_write16(
        cdb: &mut [u8; 16],
        lba: u64,
        blocks: u32,
        flags: u8,
        control: u8,
    ) {
        *cdb = Write16::new(lba, blocks)
            .flags(flags)
            .control(control)
            .build();
    }
}

pub mod test_unit_ready {
    use crate::scsi_cdb::TestUnitReady;

    pub fn build_test_unit_ready(cdb: &mut [u8; 16], control: u8) {
        *cdb = TestUnitReady::new().control(control).build();
    }
}

pub mod xdwrite_read {
    use crate::scsi_cdb::XdWriteRead10;

    pub fn build_xdwrite_read10(
        cdb: &mut [u8; 16],
        lba: u32,
        write_blocks: u16,
        _read_blocks: u16,
        flags: u8,
        control: u8,
    ) {
        *cdb = XdWriteRead10::new(lba, write_blocks)
            .flags(flags)
            .control(control)
            .build();
    }
}

pub mod read_capacity {
    pub use crate::scsi_cdb::responses::read_capacity::*;
    use crate::scsi_cdb::{ReadCapacity10, ReadCapacity16};

    pub fn build_read_capacity10(cdb: &mut [u8; 16], lba: u32, pmi: bool, control: u8) {
        *cdb = ReadCapacity10::new().lba(lba, pmi).control(control).build();
    }
    pub fn build_read_capacity16(
        cdb: &mut [u8; 16],
        lba: u64,
        pmi: bool,
        alloc_len: u32,
        control: u8,
    ) {
        *cdb = ReadCapacity16::new()
            .lba(lba, pmi)
            .allocation_length(alloc_len)
            .control(control)
            .build();
    }
}

pub mod inquiry {
    use crate::scsi_cdb::Inquiry;
    pub use crate::scsi_cdb::{VpdPage, responses::inquiry::*};
    pub const INQUIRY_OPCODE: u8 = Inquiry::OPCODE;
    pub fn fill_inquiry_standard(cdb: &mut [u8; 16], allocation_len: u8, control: u8) {
        *cdb = Inquiry::standard(allocation_len.into())
            .control(control)
            .build();
    }
    pub fn fill_inquiry_standard_simple(cdb: &mut [u8; 16], allocation_len: u8) {
        fill_inquiry_standard(cdb, allocation_len, 0x00)
    }
    pub fn fill_inquiry_vpd(
        cdb: &mut [u8; 16],
        page: VpdPage,
        allocation_len: u8,
        control: u8,
    ) {
        *cdb = Inquiry::vpd(page, allocation_len.into())
            .control(control)
            .build();
    }
    /// Preserves the legacy high byte of the INQUIRY allocation length.
    pub fn fill_inquiry_vpd_with_subpage(
        cdb: &mut [u8; 16],
        page: VpdPage,
        subpage_code: u8,
        allocation_len: u8,
        control: u8,
    ) {
        *cdb = Inquiry::vpd(page, u16::from_be_bytes([subpage_code, allocation_len]))
            .control(control)
            .build();
    }
    pub fn fill_inquiry_vpd_simple(
        cdb: &mut [u8; 16],
        page_code: VpdPage,
        allocation_len: u8,
    ) {
        fill_inquiry_vpd(cdb, page_code, allocation_len, 0x00)
    }
}

pub mod mod_sense {
    pub use crate::scsi_cdb::PageControl;
    use crate::scsi_cdb::{ModeSense6, ModeSense10};
    pub const MODE_SENSE_6: u8 = ModeSense6::OPCODE;
    pub const MODE_SENSE_10: u8 = ModeSense10::OPCODE;
    pub fn fill_mode_sense6(
        cdb: &mut [u8; 16],
        dbd: bool,
        pc: PageControl,
        page_code: u8,
        subpage_code: u8,
        allocation_len: u8,
        control: u8,
    ) {
        *cdb = ModeSense6::new(page_code, allocation_len)
            .disable_block_descriptors(dbd)
            .page_control(pc)
            .subpage(subpage_code)
            .control(control)
            .build();
    }
    pub fn fill_mode_sense6_simple(
        cdb: &mut [u8; 16],
        page_code: u8,
        allocation_len: u8,
    ) {
        fill_mode_sense6(
            cdb,
            true,
            PageControl::Current,
            page_code,
            0x00,
            allocation_len,
            0x00,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn fill_mode_sense10(
        cdb: &mut [u8; 16],
        dbd: bool,
        llbaa: bool,
        pc: PageControl,
        page_code: u8,
        subpage_code: u8,
        allocation_len: u16,
        control: u8,
    ) {
        *cdb = ModeSense10::new(page_code, allocation_len)
            .disable_block_descriptors(dbd)
            .long_lba(llbaa)
            .page_control(pc)
            .subpage(subpage_code)
            .control(control)
            .build();
    }
    pub fn fill_mode_sense10_simple(
        cdb: &mut [u8; 16],
        page_code: u8,
        allocation_len: u16,
    ) {
        fill_mode_sense10(
            cdb,
            true,
            false,
            PageControl::Current,
            page_code,
            0x00,
            allocation_len,
            0x00,
        )
    }
}

pub mod report_luns {
    use crate::scsi_cdb::ReportLuns;
    pub use crate::scsi_cdb::select_report;
    pub const REPORT_LUNS: u8 = ReportLuns::OPCODE;
    pub fn fill_report_luns(
        cdb: &mut [u8; 16],
        select: u8,
        allocation_len: u32,
        control: u8,
    ) {
        *cdb = ReportLuns::new(allocation_len)
            .select(select)
            .control(control)
            .build();
    }
    pub fn fill_report_luns_simple(cdb: &mut [u8; 16], allocation_len: u32) {
        fill_report_luns(cdb, select_report::ALL, allocation_len, 0x00)
    }
}

pub mod request_sense {
    use crate::scsi_cdb::RequestSense;
    pub const REQUEST_SENSE: u8 = RequestSense::OPCODE;
    pub fn fill_request_sense(
        cdb: &mut [u8; 16],
        desc: bool,
        allocation_len: u8,
        control: u8,
    ) {
        *cdb = RequestSense::new(allocation_len)
            .descriptor_format(desc)
            .control(control)
            .build();
    }
    pub fn fill_request_sense_simple(cdb: &mut [u8; 16], allocation_len: u8) {
        fill_request_sense(cdb, false, allocation_len, 0x00)
    }
}
