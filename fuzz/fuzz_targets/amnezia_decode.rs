#![no_main]
//! AmneziaWG parameter validation and packet decoding. Arbitrary bytes are read
//! into an `AmneziaParams`; when those params validate, the same bytes are run
//! through `decode_packet`. The decoder must never panic, and any offset it
//! returns has to point at a readable four-byte type word inside the datagram,
//! because the caller rebuilds the packet from `packet[offset..]`.

use libfuzzer_sys::fuzz_target;
use zero_protocol::amnezia::{decode_packet, AmneziaParams, HeaderRange, RangeU16};

/// Read a little-endian `u16`, or zero when the input is exhausted. Returning a
/// default instead of panicking keeps short inputs useful: they still produce a
/// deterministic (if degenerate) parameter set to validate and decode with.
fn take_u16(data: &[u8], cursor: &mut usize) -> u16 {
    let value = data
        .get(*cursor..*cursor + 2)
        .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
        .unwrap_or(0);
    *cursor += 2;
    value
}

fn take_u32(data: &[u8], cursor: &mut usize) -> u32 {
    let value = data
        .get(*cursor..*cursor + 4)
        .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        .unwrap_or(0);
    *cursor += 4;
    value
}

fn take_range(data: &[u8], cursor: &mut usize) -> RangeU16 {
    RangeU16 {
        min: take_u16(data, cursor),
        max: take_u16(data, cursor),
    }
}

fn take_header(data: &[u8], cursor: &mut usize) -> HeaderRange {
    HeaderRange {
        min: take_u32(data, cursor),
        max: take_u32(data, cursor),
    }
}

fuzz_target!(|data: &[u8]| {
    let mut cursor = 0usize;
    let params = AmneziaParams {
        junk_count: take_u16(data, &mut cursor),
        junk_size: take_range(data, &mut cursor),
        init_padding: take_range(data, &mut cursor),
        response_padding: take_range(data, &mut cursor),
        cookie_padding: take_range(data, &mut cursor),
        transport_padding: take_range(data, &mut cursor),
        init_header: take_header(data, &mut cursor),
        response_header: take_header(data, &mut cursor),
        cookie_header: take_header(data, &mut cursor),
        transport_header: take_header(data, &mut cursor),
    };

    // Unusable params are rejected before any datagram is decoded; there is then
    // nothing to assert beyond the rejection itself.
    if params.validate().is_err() {
        return;
    }

    // `decode_packet` mutates the datagram in place, so decode a copy of the
    // fuzz input. A returned offset must leave room for the four-byte type word
    // it restores, otherwise the caller would read out of bounds.
    let mut packet = data.to_vec();
    if let Ok(Some(offset)) = decode_packet(params, &mut packet) {
        assert!(
            offset + 4 <= packet.len(),
            "decode offset {offset} leaves no four-byte header in a {} byte datagram",
            packet.len()
        );
    }
});
