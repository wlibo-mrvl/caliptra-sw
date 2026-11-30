// Licensed under the Apache-2.0 license

//! Staging buffer for `ACVP_TEST` requests that do not fit the 16 KiB subsystem mailbox.
//!
//! A few vectors (AES-GCM decrypt with 8192 bytes of AAD and 8192 bytes of ciphertext) are larger than one
//! mailbox request. The host writes such data into the buffer in several `ACVP_TARGET_STAGE_WRITE` calls, then
//! sends one request that names the staged lengths. The buffer is `Drivers::acvp_stage`, a field that exists
//! only in `acvp` builds.
//!
//! It is not a `static`: this firmware has no `.bss`, the `.data` region has no room (the persistent data sits
//! right behind it), and a `.data` static would move the 1 KiB-aligned interrupt vector table. The Runtime's free
//! RAM is the headroom of its stack, which is where `Drivers` lives.

use super::{invalid, Fields, Outcome};
use crate::Drivers;
use caliptra_error::CaliptraResult;

/// Size of the staging buffer: AAD and ciphertext of one vector, 8192 bytes each.
pub(crate) const STAGE_SIZE: usize = 16 * 1024;

/// `ACVP_TARGET_STAGE_WRITE`. Fields: [offset u32][data]. Copies `data` to `offset` in the buffer.
pub(crate) fn write(drivers: &mut Drivers, fields: &mut Fields) -> CaliptraResult<Outcome> {
    let offset = fields.next_u32()? as usize;
    let data = fields.next()?;
    let end = offset.checked_add(data.len()).ok_or_else(invalid)?;
    let dst = drivers.acvp_stage.get_mut(offset..end).ok_or_else(invalid)?;
    for (d, s) in dst.iter_mut().zip(data.iter()) {
        // SAFETY: `s` is a reference into the request field; a byte read is always aligned. Volatile so the copy
        // stays byte-wise: the mailbox does not tolerate the misaligned word loads a bulk copy may use.
        *d = unsafe { core::ptr::read_volatile(s) };
    }
    Ok(Outcome::Data(0))
}
