use super::*;

const CURL: &[u8] = include_bytes!("../../../tests/fixtures/curl.pcap");

//24-byte global header with this magic and link type
fn header(magic: [u8; 4], link_type: [u8; 4]) -> Vec<u8> {
    let mut bytes = magic.to_vec();
    bytes.extend([0; 16]); // version, unused, snaplen
    bytes.extend(link_type);
    bytes
}

#[test]
fn curl_capture_is_little_endian() {
    assert_eq!(read_global_header(CURL).unwrap(), ByteOrder::Little);
}

#[test]
fn reads_big_endian() {
    let bytes = header([0xa1, 0xb2, 0xc3, 0xd4], [0, 0, 0, 1]);
    assert_eq!(read_global_header(&bytes).unwrap(), ByteOrder::Big);
}

#[test]
fn link_type_uses_byte_order() {
    //1 written as big endian, read as little endian = 16777216
    let bytes = header([0xd4, 0xc3, 0xb2, 0xa1], [0, 0, 0, 1]);
    assert!(matches!(
        read_global_header(&bytes),
        Err(PcapError::BadLinkType(16777216))
    ));
}

#[test]
fn rejects_short_header() {
    assert!(matches!(
        read_global_header(&CURL[..23]),
        Err(PcapError::HeaderTooShort { got: 23 })
    ));
}

#[test]
fn rejects_pcapng() {
    let bytes = header([0x0a, 0x0d, 0x0d, 0x0a], [1, 0, 0, 0]);
    assert!(matches!(
        read_global_header(&bytes),
        Err(PcapError::BadMagic([0x0a, 0x0d, 0x0d, 0x0a]))
    ));
}

#[test]
fn rejects_loopback_link_type() {
    //link type 0 = macos lo0 capture
    let bytes = header([0xd4, 0xc3, 0xb2, 0xa1], [0, 0, 0, 0]);
    assert!(matches!(
        read_global_header(&bytes),
        Err(PcapError::BadLinkType(0))
    ));
}
