// Licensed under the Apache-2.0 license

//! CSR generators that sign with the Runtime alias key (`generate_attested_ecc_csr`,
//! `generate_rt_alias_ecc_csr`). An `acvp` build of those functions signs the message given here.

use super::{emit, invalid, Fields, Outcome};
use crate::attested_csr::{acvp_generate_rt_alias_ecc_csr, DevIdKeyType, MAX_CSR_SIZE};
use crate::pcr::GetPcrQuoteCmd;
use arrayvec::ArrayVec;
use caliptra_common::mailbox_api::{AlgorithmType, QuotePcrsEcc384Req, QuotePcrsEcc384Resp};
use zerocopy::{FromBytes, IntoBytes};
use crate::Drivers;
use caliptra_api::mailbox::*;
use caliptra_error::CaliptraResult;

const MAX_MSG: usize = 512;

/// Fields: [message]. Response: qx || qy || (COSE_Sign1 | DER CSR).
pub(crate) fn sign(
    drivers: &mut Drivers,
    target: u32,
    fields: &mut Fields,
    out: &mut [u8],
) -> CaliptraResult<Outcome> {
    let msg = fields.next()?;
    if msg.len() > MAX_MSG {
        return Err(invalid());
    }
    let rt_pub_key = drivers.persistent_data.get().rom.fht.rt_dice_ecc_pub_key;
    let mut result = [0u8; 96 + MAX_CSR_SIZE];
    let blob_len = match target {
        ACVP_TARGET_ATTESTED_ECC_CSR => {
            let mut buf = [0u8; 1024];
            let rt_key_id = [0u8; 20];
            let mut payload = [0u8; MAX_MSG];
            copy_bytes(&mut payload[..msg.len()], msg);
            let n = DevIdKeyType::RtAlias.generate_attested_ecc_csr(
                drivers,
                &payload[..msg.len()],
                &rt_key_id,
                &mut buf,
            )?;
            result[96..96 + n].copy_from_slice(buf.get(..n).ok_or_else(invalid)?);
            n
        }
        ACVP_TARGET_RT_ALIAS_ECC_CSR => {
            let mut csr_buf = [0u8; MAX_CSR_SIZE];
            csr_buf[..4].copy_from_slice(&(msg.len() as u32).to_le_bytes());
            copy_bytes(&mut csr_buf[4..4 + msg.len()], msg);
            let n = acvp_generate_rt_alias_ecc_csr(drivers, &mut csr_buf)?;
            result[96..96 + n].copy_from_slice(csr_buf.get(..n).ok_or_else(invalid)?);
            n
        }
        _ => return Err(invalid()),
    };
    result[..48].copy_from_slice(&<[u8; 48]>::from(&rt_pub_key.x));
    result[48..96].copy_from_slice(&<[u8; 48]>::from(&rt_pub_key.y));
    emit(out, &result[..96 + blob_len])
}

/// Copies from the mailbox with byte loads (see `read_array`).
fn copy_bytes(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        // SAFETY: `s` is a reference into the request field; a byte read is always aligned.
        *d = unsafe { core::ptr::read_volatile(s) };
    }
}

/// `get_pcr_quote` (QUOTE_PCRS_ECC384): the real command with the `[ACVP patch]` in `GetPcrQuoteCmd` signing the lab's message
/// with the Runtime alias key (the quote's own key, the FMC alias key, is use-locked against firmware). Fields: [message]. Response: qx || qy || r || s || digest (the quote's 48-byte digest).
pub(crate) fn quote_pcrs(
    drivers: &mut Drivers,
    fields: &mut Fields,
    out: &mut [u8],
) -> CaliptraResult<Outcome> {
    let msg = fields.next()?;
    let mut message = ArrayVec::<u8, { super::QUOTE_MESSAGE_MAX }>::new();
    for byte in msg {
        // SAFETY: `byte` is a reference into the request field; a byte read is always aligned.
        message
            .try_push(unsafe { core::ptr::read_volatile(byte) })
            .map_err(|_| invalid())?;
    }
    drivers.acvp_quote_message = Some(message);

    let req = QuotePcrsEcc384Req {
        hdr: MailboxReqHeader::default(),
        nonce: [0u8; 32],
    };
    let mut resp = [0u8; core::mem::size_of::<QuotePcrsEcc384Resp>()];
    let result = GetPcrQuoteCmd::execute(drivers, AlgorithmType::Ecc384, req.as_bytes(), &mut resp);
    // A failed command must not leave the message behind for the next (production) quote.
    drivers.acvp_quote_message = None;
    result?;

    let quote = QuotePcrsEcc384Resp::ref_from_bytes(&resp).map_err(|_| invalid())?;
    let rt_pub_key = drivers.persistent_data.get().rom.fht.rt_dice_ecc_pub_key;
    let mut data = [0u8; 240];
    data[..48].copy_from_slice(&<[u8; 48]>::from(&rt_pub_key.x));
    data[48..96].copy_from_slice(&<[u8; 48]>::from(&rt_pub_key.y));
    data[96..144].copy_from_slice(&quote.signature_r);
    data[144..192].copy_from_slice(&quote.signature_s);
    data[192..240].copy_from_slice(&quote.digest);
    emit(out, &data)
}

