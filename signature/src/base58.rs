//! Base58check of keys and signatures, fast for long payloads.
//!
//! The `bs58` crate converts digit by digit: its time grows with the square of the length. That
//! is nothing for a version 0 key or signature (32 and 64 bytes), but the version 1 ones are long:
//! a 2,050-byte public key and a 3,406-byte signature (about 2,800 and 4,700 characters). With `bs58`,
//! decoding such a signature takes milliseconds, and a node parses one for every operation it
//! receives in text form.
//!
//! Above [`SHORT_PAYLOAD`] bytes the conversion here works on machine words: ten base58 digits at
//! a time into 64-bit limbs when decoding, five digits at a time out of 32-bit limbs when
//! encoding. It is still quadratic, with a much smaller constant. The output is the same as
//! `bs58` with `with_check` (Bitcoin alphabet, one '1' per leading zero byte, 4-byte double
//! SHA-256 checksum); shorter payloads still go through `bs58`, so version 0 keys, signatures and
//! addresses take the same path as before.

use aws_lc_rs::digest::{digest, SHA256};

/// Payloads up to this length (checksum excluded) are left to `bs58`, which is fast there.
const SHORT_PAYLOAD: usize = 128;
/// The longest string of a payload of [`SHORT_PAYLOAD`] bytes plus checksum: 132 bytes are at
/// most 181 base58 digits (1.366 digits per byte, rounded up).
const SHORT_STRING: usize = 181;

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const DIGITS: [u8; 128] = {
    let mut table = [255u8; 128];
    let mut i = 0;
    while i < 58 {
        table[ALPHABET[i] as usize] = i as u8;
        i += 1;
    }
    table
};

fn checksum(payload: &[u8]) -> [u8; 4] {
    let once = digest(&SHA256, payload);
    let twice = digest(&SHA256, once.as_ref());
    let mut out = [0u8; 4];
    out.copy_from_slice(&twice.as_ref()[..4]);
    out
}

/// Base58check of `payload`: the same string as `bs58::encode(payload).with_check()`.
pub fn encode_check(payload: &[u8]) -> String {
    if payload.len() <= SHORT_PAYLOAD {
        return bs58::encode(payload).with_check().into_string();
    }
    let mut data = Vec::with_capacity(payload.len() + 4);
    data.extend_from_slice(payload);
    data.extend_from_slice(&checksum(payload));
    encode(&data)
}

/// The payload of a base58check string, checksum verified and removed: the same result as
/// `bs58::decode(text).with_check(None)`. Errors are described in text. A text whose payload would
/// be longer than `max_payload` bytes is refused before it is decoded: the time still grows with
/// the square of the length.
pub fn decode_check(text: &str, max_payload: usize) -> Result<Vec<u8>, String> {
    if text.len() > core_hash::max_bs58_text_length(max_payload) {
        return Err("too long".to_string());
    }
    if text.len() <= SHORT_STRING {
        return bs58::decode(text)
            .with_check(None)
            .into_vec()
            .map_err(|err| err.to_string());
    }
    let mut data = decode(text)?;
    if data.len() < 4 {
        return Err("too short for a checksum".to_string());
    }
    let payload_len = data.len() - 4;
    if checksum(&data[..payload_len]) != data[payload_len..] {
        return Err("invalid checksum".to_string());
    }
    data.truncate(payload_len);
    Ok(data)
}

/// Plain base58 of `data` (no checksum added).
fn encode(data: &[u8]) -> String {
    let zeros = data.iter().take_while(|byte| **byte == 0).count();
    let rest = &data[zeros..];
    // The number as 32-bit limbs, most significant first.
    let pad = (4 - rest.len() % 4) % 4;
    let mut limbs: Vec<u32> = Vec::with_capacity(rest.len() / 4 + 1);
    let mut word = [0u8; 4];
    let mut filled = pad;
    for byte in rest {
        word[filled] = *byte;
        filled += 1;
        if filled == 4 {
            limbs.push(u32::from_be_bytes(word));
            filled = 0;
        }
    }
    // Divided by 58^5 again and again: each remainder gives five digits.
    const DIVISOR: u64 = 58 * 58 * 58 * 58 * 58;
    let mut digits: Vec<u8> = Vec::with_capacity(rest.len() * 1366 / 1000 + 6);
    let mut start = limbs.iter().take_while(|limb| **limb == 0).count();
    while start < limbs.len() {
        let mut remainder: u64 = 0;
        for limb in limbs[start..].iter_mut() {
            let current = (remainder << 32) | u64::from(*limb);
            *limb = (current / DIVISOR) as u32;
            remainder = current % DIVISOR;
        }
        while start < limbs.len() && limbs[start] == 0 {
            start += 1;
        }
        for _ in 0..5 {
            digits.push((remainder % 58) as u8);
            remainder /= 58;
        }
    }
    // The digits are least significant first: the zeros at the end are leading zeros.
    while digits.last() == Some(&0) {
        digits.pop();
    }
    let mut out = String::with_capacity(zeros + digits.len());
    out.extend(std::iter::repeat_n('1', zeros));
    out.extend(
        digits
            .iter()
            .rev()
            .map(|digit| ALPHABET[*digit as usize] as char),
    );
    out
}

/// The bytes of a plain base58 string (no checksum check).
fn decode(text: &str) -> Result<Vec<u8>, String> {
    let bytes = text.as_bytes();
    let zeros = bytes.iter().take_while(|char| **char == b'1').count();
    let rest = &bytes[zeros..];
    // The number as 64-bit limbs, least significant first, fed ten digits at a time
    // (58^10 < 2^59).
    let mut limbs: Vec<u64> = Vec::with_capacity(rest.len() * 733 / 8000 + 2);
    for chunk in rest.chunks(10) {
        let mut value: u64 = 0;
        let mut multiplier: u64 = 1;
        for char in chunk {
            let digit = DIGITS.get(*char as usize).copied().unwrap_or(255);
            if digit == 255 {
                return Err(format!("invalid base58 character {:?}", *char as char));
            }
            value = value * 58 + u64::from(digit);
            multiplier *= 58;
        }
        let mut carry = u128::from(value);
        for limb in limbs.iter_mut() {
            let product = u128::from(*limb) * u128::from(multiplier) + carry;
            *limb = product as u64;
            carry = product >> 64;
        }
        if carry != 0 {
            limbs.push(carry as u64);
        }
    }
    let mut out = vec![0u8; zeros];
    out.reserve(limbs.len() * 8);
    let mut significant = false;
    for limb in limbs.iter().rev() {
        for byte in limb.to_be_bytes() {
            if significant || byte != 0 {
                significant = true;
                out.push(byte);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, RngCore, SeedableRng};

    #[test]
    fn same_strings_and_payloads_as_bs58() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(58);
        let mut lengths: Vec<usize> = (0..300).collect();
        // around the version 1 public key (2,050 bytes) and signature (3,406 bytes)
        lengths.extend([2049, 2050, 2051, 3405, 3406, 3407, 4096, 5000]);
        for len in lengths {
            for round in 0..4 {
                let mut payload = vec![0u8; len];
                rng.fill_bytes(&mut payload);
                // leading zero bytes, and payloads of zeros only
                let zeros = match round {
                    0 => 0,
                    1 => rng.gen_range(0..=len.min(3)),
                    2 => rng.gen_range(0..=len),
                    _ => len,
                };
                payload[..zeros].fill(0);
                let expected = bs58::encode(&payload).with_check().into_string();
                assert_eq!(
                    encode_check(&payload),
                    expected,
                    "encode, length {len}, round {round}"
                );
                assert_eq!(
                    encode(&payload),
                    bs58::encode(&payload).into_string(),
                    "plain encode, length {len}, round {round}"
                );
                assert_eq!(
                    decode_check(&expected, payload.len()).unwrap(),
                    payload,
                    "decode, length {len}"
                );
                let plain = bs58::encode(&payload).into_string();
                assert_eq!(
                    decode(&plain).unwrap(),
                    payload,
                    "plain decode, length {len}"
                );
            }
        }
    }

    #[test]
    fn damaged_strings_refused() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(59);
        for len in [200usize, 2050, 3406] {
            let mut payload = vec![0u8; len];
            rng.fill_bytes(&mut payload);
            let text = encode_check(&payload);
            // one digit changed: checksum (or, rarely, the length) no longer matches
            let mut changed = text.clone().into_bytes();
            let at = rng.gen_range(0..changed.len());
            changed[at] = if changed[at] == b'2' { b'3' } else { b'2' };
            let changed = String::from_utf8(changed).unwrap();
            assert!(
                decode_check(&changed, len).is_err(),
                "length {len}: a changed digit was accepted"
            );
            assert!(bs58::decode(&changed).with_check(None).into_vec().is_err());
            // characters outside the alphabet
            for bad in ['0', 'O', 'I', 'l', '+', 'é'] {
                let mut text = text.clone();
                text.insert(text.len() / 2, bad);
                assert!(
                    decode_check(&text, 4_000).is_err(),
                    "length {len}: {bad:?} accepted"
                );
            }
            // cut short
            assert!(decode_check(&text[..text.len() - 1], 4_000).is_err());
        }
    }

    /// Compared with `bs58` on the same machine, at the same moment, so that the load of the
    /// machine does not decide: this is about 60 times faster in release, 10 here is far from
    /// both.
    #[test]
    fn a_long_signature_is_faster_than_with_bs58() {
        let payload = vec![0xa5u8; 3406];
        let text = encode_check(&payload);
        let time = |decode: &dyn Fn() -> usize| {
            let started = std::time::Instant::now();
            for _ in 0..10 {
                assert_eq!(decode(), 3406);
            }
            started.elapsed()
        };
        let reference = time(&|| {
            bs58::decode(&text)
                .with_check(None)
                .into_vec()
                .unwrap()
                .len()
        });
        let ours = time(&|| decode_check(&text, 3406).unwrap().len());
        assert!(
            ours * 10 < reference,
            "{ours:?} against {reference:?} with bs58"
        );
    }
}
