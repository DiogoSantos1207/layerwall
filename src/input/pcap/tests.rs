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

#[test]
fn reads_all_curl_records() {
    let capture = read_pcap(CURL).unwrap();
    assert_eq!(capture.records.len(), 31);
    assert!(capture.cut.is_none());
}

#[test]
fn first_record_header() {
    let first = &read_pcap(CURL).unwrap().records[0];
    assert_eq!(first.ts_sec, 1798573752);
    assert_eq!(first.ts_usec, 663533);
    assert_eq!(first.data.len(), 78); // syn: 14 ethernet + 20 ip + 44 tcp
}

#[test]
fn timestamps_never_go_back() {
    let records = read_pcap(CURL).unwrap().records;
    for pair in records.windows(2) {
        let before = (pair[0].ts_sec, pair[0].ts_usec);
        let after = (pair[1].ts_sec, pair[1].ts_usec);
        assert!(before <= after);
    }
}

#[test]
fn header_only_has_no_records() {
    let capture = read_pcap(&CURL[..24]).unwrap();
    assert!(capture.records.is_empty());
    assert!(capture.cut.is_none());
}

#[test]
fn cut_record_header() {
    //10 of the 16 header bytes
    let capture = read_pcap(&CURL[..34]).unwrap();
    assert!(capture.records.is_empty());
    assert!(matches!(
        capture.cut,
        Some(PcapError::RecordTooShort {
            packet: 1,
            needed: 16,
            got: 10
        })
    ));
}

#[test]
fn cut_packet_keeps_the_ones_before() {
    //last byte of the last packet missing
    let capture = read_pcap(&CURL[..CURL.len() - 1]).unwrap();
    assert_eq!(capture.records.len(), 30);
    assert!(matches!(
        capture.cut,
        Some(PcapError::RecordTooShort { packet: 31, .. })
    ));
}

#[test]
fn bad_header_stops_before_records() {
    let mut bytes = CURL.to_vec();
    bytes[0] = 0;
    assert!(matches!(read_pcap(&bytes), Err(PcapError::BadMagic(_))));
}

//14-byte ethernet header with this type, then the payload
fn frame(ether_type: [u8; 2], payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 12]; // macs
    bytes.extend(ether_type);
    bytes.extend(payload);
    bytes
}

#[test]
fn every_curl_record_is_ipv4() {
    for record in read_pcap(CURL).unwrap().records {
        let ip = strip_ethernet(&record.data).unwrap();
        assert_eq!(ip[0], 0x45); // version 4, ihl 5
    }
}

#[test]
fn stripped_record_parses() {
    use crate::parser::{Transport, parse};
    let first = &read_pcap(CURL).unwrap().records[0];
    let packet = parse(strip_ethernet(&first.data).unwrap()).unwrap();
    assert_eq!(
        packet.ip.dst,
        "1.1.1.1".parse::<std::net::Ipv4Addr>().unwrap()
    );
    assert!(matches!(packet.transport, Transport::Tcp(tcp) if tcp.dst_port == 443));
}

#[test]
fn skips_ipv6_and_arp() {
    assert!(matches!(
        strip_ethernet(&frame([0x86, 0xdd], &[0x60])),
        Err(EthernetError::NotIpv4(0x86dd))
    ));
    assert!(matches!(
        strip_ethernet(&frame([0x08, 0x06], &[0])),
        Err(EthernetError::NotIpv4(0x0806))
    ));
}

#[test]
fn rejects_short_frame() {
    assert!(matches!(
        strip_ethernet(&[0; 13]),
        Err(EthernetError::TooShort { got: 13 })
    ));
}

#[test]
fn header_only_frame_is_empty() {
    //ethernet is fine, parse() rejects the empty ipv4 part later
    assert!(
        strip_ethernet(&frame([0x08, 0x00], &[]))
            .unwrap()
            .is_empty()
    );
}
