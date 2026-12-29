//! Decoding of base58check text of a bounded length.

/// Longest payload, in bytes, of the text form of an id or an address: a version and a 32-byte
/// hash, with room to spare.
pub const MAX_ID_BYTES: usize = 64;

/// Decodes `text` (base58 with a 4-byte checksum) if its payload can be at most `max_payload`
/// bytes long; `BufferTooSmall` otherwise.
///
/// Decoding takes a time that grows with the square of the length: seconds of processor time for
/// a megabyte. Text received from others is measured before it is decoded, and each caller knows
/// the longest payload it can accept.
pub fn decode_bs58_check(text: &str, max_payload: usize) -> Result<Vec<u8>, bs58::decode::Error> {
    if text.len() > max_bs58_text_length(max_payload) {
        return Err(bs58::decode::Error::BufferTooSmall);
    }
    bs58::decode(text).with_check(None).into_vec()
}

/// Upper bound of the length of the text of `payload` bytes and their checksum: a byte takes
/// log(256) / log(58) = 1.366 characters.
pub const fn max_bs58_text_length(payload: usize) -> usize {
    (payload + 4) * 138 / 100 + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_payload_within_the_limit_is_decoded() {
        for length in [0, 1, 32, 33, 64, 1_985, 3_374] {
            // the longest and the shortest texts of a length: 0xff and 0x00 bytes
            for byte in [0xff, 0x00, 0x01] {
                let payload = vec![byte; length];
                let text = bs58::encode(&payload).with_check().into_string();
                assert!(
                    text.len() <= max_bs58_text_length(length),
                    "{length} x {byte}"
                );
                assert_eq!(decode_bs58_check(&text, length).unwrap(), payload);
            }
        }
    }

    #[test]
    fn a_longer_text_is_refused_without_decoding() {
        // decoding 4 MB would take more than half an hour: the bound is far from both
        let text = "2".repeat(4 << 20);
        let started = std::time::Instant::now();
        assert_eq!(
            decode_bs58_check(&text, 3_374),
            Err(bs58::decode::Error::BufferTooSmall)
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(60));
    }
}
