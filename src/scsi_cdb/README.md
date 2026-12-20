# scsi-cdb

Transport-independent SCSI commands. Use `as_bytes()` for a native 6, 10, 12
or 16 byte command and `build()` for a zero-padded 16 byte iSCSI CDB.

```rust
use iscsi_client_rs::scsi_cdb::{Inquiry, Read10, ReadCapacity16};

let read = Read10::new(42, 8).fua(true);
assert_eq!(read.as_bytes().len(), 10);
let cdb: [u8; 16] = read.build();
assert_eq!(cdb[0], 0x28);
let inquiry = Inquiry::standard(96).build();
let capacity = ReadCapacity16::new().build();
```

The command layouts in `commands` adapt Cdb10, Cdb16, CdbInquiry,
CdbRequestSense, ModeSense, ModeSense10 and ReportLuns from
[Microsoft OpenVMM scsi_defs](https://github.com/microsoft/openvmm/blob/1f64ee1b669708b2938e2c66333b7cb9502c881f/vm/devices/storage/scsi_defs/src/lib.rs).
The original MIT notice is in LICENSE-OpenVMM. Project code is licensed
under AGPL-3.0-or-later.

## Provisioning

WRITE SAME takes one logical block of pattern data. The CDB specifies how
many destination blocks to overwrite. UNMAP generates its own parameter list.
Check provisioning support, block size and device limits before submitting
either command. Reading deallocated blocks need not return zeroes on all targets.

```rust
use iscsi_client_rs::scsi_cdb::{Unmap, WriteSame10, WriteSame16};

let repeat = WriteSame10::new(1024, 8)?.build();
let repeat_large = WriteSame16::new(1 << 40, 8)?.build();
let (cdb, data_out) = Unmap::new(&[(1024, 8), (4096, 16)])?.build();
assert_eq!(data_out.len(), 40);
# Ok::<(), anyhow::Error>(())
```
