// Licensed under the Apache-2.0 license

//! AES-256 CBC and CTR targets (raw key and IV, no key vault).

use super::{invalid, read_array, Fields, Outcome};
use crate::Drivers;
use caliptra_drivers::{
    preconditioned_aes::preconditioned_aes_encrypt, Aes, AesKey, AesOperation, Array4x16, HmacKey,
    LEArray4x3, LEArray4x4, LEArray4x8, Trng, AES_BLOCK_SIZE_BYTES,
};
use caliptra_error::{CaliptraError, CaliptraResult};
use zerocopy::{transmute, IntoBytes};

fn key_and_iv(fields: &mut Fields) -> CaliptraResult<(LEArray4x8, LEArray4x4)> {
    let key: [u8; 32] = read_array(fields.next()?)?;
    let iv: [u8; 16] = read_array(fields.next()?)?;
    Ok((transmute!(key), transmute!(iv)))
}

pub(crate) fn aes_cbc(
    drivers: &mut Drivers,
    fields: &mut Fields,
    out: &mut [u8],
) -> CaliptraResult<Outcome> {
    let op = match fields.next_u32()? {
        1 => AesOperation::Encrypt,
        2 => AesOperation::Decrypt,
        _ => return Err(invalid()),
    };
    let (key, iv) = key_and_iv(fields)?;
    let data = fields.next()?;
    if data.len() % AES_BLOCK_SIZE_BYTES != 0 {
        return Err(invalid());
    }
    let dst = out
        .get_mut(..data.len())
        .ok_or(CaliptraError::RUNTIME_INSUFFICIENT_MEMORY)?;
    drivers.aes.aes_256_cbc(&key, &iv, op, data, dst)?;
    Ok(Outcome::Data(data.len()))
}

/// CTR encryption and decryption are the same operation.
pub(crate) fn aes_ctr(
    drivers: &mut Drivers,
    fields: &mut Fields,
    out: &mut [u8],
) -> CaliptraResult<Outcome> {
    let (key, iv) = key_and_iv(fields)?;
    let data = fields.next()?;
    let dst = out
        .get_mut(..data.len())
        .ok_or(CaliptraError::RUNTIME_INSUFFICIENT_MEMORY)?;
    drivers.aes.aes_256_ctr(&key, &iv, 0, data, dst)?;
    Ok(Outcome::Data(data.len()))
}

/// AES-256 CMAC (SP 800-38B) with a raw key.
pub(crate) fn aes_cmac(
    drivers: &mut Drivers,
    fields: &mut Fields,
    out: &mut [u8],
) -> CaliptraResult<Outcome> {
    let key: [u8; 32] = read_array(fields.next()?)?;
    let key: LEArray4x8 = transmute!(key);
    let msg = fields.next()?;
    let mac = drivers.aes.cmac(AesKey::Array(&key), msg)?;
    super::emit(out, mac.as_bytes())
}

/// `Aes::aes_256_gcm_decrypt` with a raw key, the IV and tag from the request. A tag mismatch is the verdict
/// FALSE (the vector's "tag fails" cases); any other driver error is reported as an error.
pub(crate) fn aes_gcm_decrypt(
    drivers: &mut Drivers,
    fields: &mut Fields,
    out: &mut [u8],
) -> CaliptraResult<Outcome> {
    let key: [u8; 32] = read_array(fields.next()?)?;
    let iv: [u8; 12] = read_array(fields.next()?)?;
    let aad = fields.next()?;
    let ct = fields.next()?;
    let tag: [u8; 16] = read_array(fields.next()?)?;
    gcm_decrypt(&mut drivers.aes, &mut drivers.trng, key, iv, tag, aad, ct, out)
}

/// The same decrypt with the AAD and the ciphertext read from the staging buffer (see `stage.rs`): the AAD at
/// offset 0, the ciphertext right behind it.
pub(crate) fn aes_gcm_decrypt_staged(
    drivers: &mut Drivers,
    fields: &mut Fields,
    out: &mut [u8],
) -> CaliptraResult<Outcome> {
    let key: [u8; 32] = read_array(fields.next()?)?;
    let iv: [u8; 12] = read_array(fields.next()?)?;
    let tag: [u8; 16] = read_array(fields.next()?)?;
    let aad_len = fields.next_u32()? as usize;
    let ct_len = fields.next_u32()? as usize;
    let total = aad_len.checked_add(ct_len).ok_or_else(invalid)?;
    let staged = drivers.acvp_stage.get(..total).ok_or_else(invalid)?;
    let (aad, ct) = staged.split_at_checked(aad_len).ok_or_else(invalid)?;
    gcm_decrypt(&mut drivers.aes, &mut drivers.trng, key, iv, tag, aad, ct, out)
}

#[allow(clippy::too_many_arguments)]
fn gcm_decrypt(
    aes: &mut Aes,
    trng: &mut Trng,
    key: [u8; 32],
    iv: [u8; 12],
    tag: [u8; 16],
    aad: &[u8],
    ct: &[u8],
    out: &mut [u8],
) -> CaliptraResult<Outcome> {
    let key: LEArray4x8 = transmute!(key);
    let iv: LEArray4x3 = transmute!(iv);
    let tag: LEArray4x4 = transmute!(tag);
    let dst = out
        .get_mut(..ct.len())
        .ok_or(CaliptraError::RUNTIME_INSUFFICIENT_MEMORY)?;
    match aes.aes_256_gcm_decrypt(trng, &iv, AesKey::Array(&key), aad, ct, dst, &tag) {
        Ok(()) => Ok(Outcome::Data(ct.len())),
        Err(e) if e == CaliptraError::RUNTIME_DRIVER_AES_INVALID_TAG => Ok(Outcome::False),
        Err(e) => Err(e),
    }
}

/// `preconditioned_aes_encrypt`: the `acvp` build of the driver function encrypts under the key passed as
/// `AesKey::Array` (see its `[ACVP patch]`); the HMAC-KDF input is a fixed all-zero key and an empty label, as
/// the derived key is replaced. Returns iv(12) || ciphertext || tag(16).
pub(crate) fn preconditioned_aes_encrypt_target(
    drivers: &mut Drivers,
    fields: &mut Fields,
    out: &mut [u8],
) -> CaliptraResult<Outcome> {
    let key: [u8; 32] = read_array(fields.next()?)?;
    let key: LEArray4x8 = transmute!(key);
    let aad = fields.next()?;
    let pt = fields.next()?;
    let total = pt.len().checked_add(12 + 16).ok_or_else(invalid)?;
    let dst = out
        .get_mut(..total)
        .ok_or(CaliptraError::RUNTIME_INSUFFICIENT_MEMORY)?;
    let (iv_dst, rest) = dst.split_at_mut_checked(12).ok_or_else(invalid)?;
    let (ct_dst, tag_dst) = rest.split_at_mut_checked(pt.len()).ok_or_else(invalid)?;
    let kdf_key = Array4x16::default();
    let res = preconditioned_aes_encrypt(
        &mut drivers.aes,
        &mut drivers.hmac,
        &mut drivers.trng,
        &mut drivers.key_vault,
        HmacKey::Array4x16(&kdf_key),
        AesKey::Array(&key),
        &[],
        aad,
        pt,
        ct_dst,
    )?;
    // Byte-wise copies: the destination sizes are fixed above, and a length mismatch is simply a short copy
    // that the size check below turns into an error (no panicking `copy_from_slice`).
    for (d, s) in iv_dst.iter_mut().zip(res.iv.as_bytes()) {
        *d = *s;
    }
    for (d, s) in tag_dst.iter_mut().zip(res.tag.as_bytes()) {
        *d = *s;
    }
    if res.iv.as_bytes().len() != iv_dst.len() || res.tag.as_bytes().len() != tag_dst.len() {
        return Err(invalid());
    }
    Ok(Outcome::Data(total))
}
