use super::*;
use crate::input::hex::readhex;

// A 20-byte TCP header: 12345 -> 80, seq 1, ack 0, window 64240.
// `offset_and_flags` is bytes 12-13, e.g. "5002" = offset 5, SYN.
fn tcp_bytes(offset_and_flags: &str) -> Vec<u8> {
    readhex(&format!(
        "303900500000000100000000{offset_and_flags}faf000000000"
    ))
    .unwrap()
}

// A full 40-byte packet: 192.168.0.1 -> 192.168.0.199, TTL 64, TCP SYN.
fn syn_packet() -> Vec<u8> {
    let mut bytes = readhex("450000281c46400040060000c0a80001c0a800c7").unwrap();
    bytes.extend(tcp_bytes("5002"));
    bytes
}

// Names of the flags that are set, in header order.
fn flags_set(offset_and_flags: &str) -> Vec<&'static str> {
    let f = parse_tcp_header(&tcp_bytes(offset_and_flags))
        .unwrap()
        .flags;
    [
        ("urg", f.urg),
        ("ack", f.ack),
        ("psh", f.psh),
        ("rst", f.rst),
        ("syn", f.syn),
        ("fin", f.fin),
    ]
    .into_iter()
    .filter(|(_, on)| *on)
    .map(|(name, _)| name)
    .collect()
}

// ---------- IPv4 ----------

#[test]
fn ipv4_reads_all_fields() {
    let ip = parse_ipv4_header(&syn_packet()).unwrap();
    assert_eq!(ip.version, 4);
    assert_eq!(ip.ihl, 5);
    assert_eq!(ip.total_length, 40);
    assert_eq!(ip.ttl, 64);
    assert_eq!(ip.protocol, 6);
    assert_eq!(ip.src, Ipv4Addr::new(192, 168, 0, 1));
    assert_eq!(ip.dst, Ipv4Addr::new(192, 168, 0, 199));
}

#[test]
fn ipv4_rejects_every_truncated_length() {
    let packet = syn_packet();
    for len in 0..packet.len() {
        assert!(parse_ipv4_header(&packet[..len]).is_err(), "len {len}");
    }
}

#[test]
fn ipv4_rejects_bad_version() {
    let mut p = syn_packet();
    p[0] = 0x65;
    assert!(parse_ipv4_header(&p).is_err());
}

#[test]
fn ipv4_rejects_ihl_too_small() {
    let mut p = syn_packet();
    p[0] = 0x44;
    assert!(parse_ipv4_header(&p).is_err());
}

#[test]
fn ipv4_rejects_ihl_longer_than_packet() {
    let mut p = syn_packet();
    p[0] = 0x4f; // claims 60 bytes, we have 40
    assert!(parse_ipv4_header(&p).is_err());
}

#[test]
fn ipv4_rejects_total_length_smaller_than_header() {
    let mut p = syn_packet();
    p[0] = 0x46; // 24-byte header
    p[3] = 20;
    assert!(parse_ipv4_header(&p).is_err());
}

#[test]
fn ipv4_accepts_options() {
    let mut p = syn_packet();
    p[0] = 0x46; // 24-byte header, total_length still 40
    assert_eq!(parse_ipv4_header(&p).unwrap().ihl, 6);
}

#[test]
fn ipv4_accepts_padding_after_packet() {
    let mut p = syn_packet();
    p.extend([0; 6]);
    assert_eq!(parse_ipv4_header(&p).unwrap().total_length, 40);
}

#[test]
fn ipv4_rejects_fragments() {
    let mut p = syn_packet();
    p[6] = 0x20; // MF set
    assert!(parse_ipv4_header(&p).is_err());
    p[6] = 0x00;
    p[7] = 0x01; // offset 1
    assert!(parse_ipv4_header(&p).is_err());
}

// ---------- TCP ----------

#[test]
fn tcp_reads_all_fields() {
    let tcp = parse_tcp_header(&tcp_bytes("5002")).unwrap();
    assert_eq!(tcp.src_port, 12345);
    assert_eq!(tcp.dst_port, 80);
    assert_eq!(tcp.sequence_number, 1);
    assert_eq!(tcp.acknowledgment_number, 0);
    assert_eq!(tcp.data_offset, 5);
    assert_eq!(tcp.window, 64240);
}

#[test]
fn tcp_reads_each_flag_alone() {
    assert_eq!(flags_set("5001"), ["fin"]);
    assert_eq!(flags_set("5002"), ["syn"]);
    assert_eq!(flags_set("5004"), ["rst"]);
    assert_eq!(flags_set("5008"), ["psh"]);
    assert_eq!(flags_set("5010"), ["ack"]);
    assert_eq!(flags_set("5020"), ["urg"]);
}

#[test]
fn tcp_reads_flag_combinations() {
    assert_eq!(flags_set("5012"), ["ack", "syn"]);
    assert_eq!(flags_set("5029"), ["urg", "psh", "fin"]); // Xmas scan
    assert!(flags_set("5000").is_empty()); // NULL scan
}

#[test]
fn tcp_ignores_ece_cwr_and_reserved_bits() {
    assert_eq!(flags_set("50c2"), ["syn"]);
    assert_eq!(flags_set("5102"), ["syn"]);
}

#[test]
fn tcp_rejects_bad_offsets() {
    assert!(parse_tcp_header(&tcp_bytes("4002")).is_err()); // below minimum
    assert!(parse_tcp_header(&tcp_bytes("f002")).is_err()); // 60 bytes, we have 20
}

#[test]
fn tcp_rejects_every_truncated_length() {
    let bytes = tcp_bytes("5002");
    for len in 0..bytes.len() {
        assert!(parse_tcp_header(&bytes[..len]).is_err(), "len {len}");
    }
}

#[test]
fn tcp_accepts_payload_after_header() {
    let mut bytes = tcp_bytes("5018");
    bytes.extend(b"Hello");
    assert_eq!(parse_tcp_header(&bytes).unwrap().data_offset, 5);
}

// ---------- UDP ----------

// 8-byte UDP header: 54321 -> 53, length 8, no checksum.
fn udp_bytes() -> Vec<u8> {
    readhex("d431003500080000").unwrap()
}

#[test]
fn udp_reads_all_fields() {
    let udp = parse_udp_header(&udp_bytes()).unwrap();
    assert_eq!(udp.src_port, 54321);
    assert_eq!(udp.dst_port, 53);
    assert_eq!(udp.length, 8);
}

#[test]
fn udp_rejects_every_truncated_length() {
    let bytes = udp_bytes();
    for len in 0..bytes.len() {
        assert!(parse_udp_header(&bytes[..len]).is_err(), "len {len}");
    }
}

#[test]
fn udp_rejects_length_below_header() {
    let mut b = udp_bytes();
    b[5] = 4;
    assert!(parse_udp_header(&b).is_err());
}

#[test]
fn udp_rejects_length_beyond_data() {
    let mut b = udp_bytes();
    b[5] = 20; // claims 20 bytes, we have 8
    assert!(parse_udp_header(&b).is_err());
}

#[test]
fn udp_accepts_bytes_after_length() {
    let mut b = udp_bytes();
    b.extend([0; 4]);
    assert_eq!(parse_udp_header(&b).unwrap().length, 8);
}

// ---------- parse ----------

#[test]
fn parse_joins_ipv4_and_tcp() {
    let packet = parse(&syn_packet()).unwrap();
    assert_eq!(packet.ip.src, Ipv4Addr::new(192, 168, 0, 1));
    match packet.transport {
        Transport::Tcp(tcp) => {
            assert_eq!(tcp.src_port, 12345);
            assert_eq!(tcp.dst_port, 80);
            assert!(tcp.flags.syn);
        }
        other => panic!("expected tcp, got {other:?}"),
    }
}

#[test]
fn parse_joins_ipv4_and_udp() {
    // 192.168.0.1 -> 192.168.0.199, proto 17, total_length 28
    let mut p = readhex("4500001c1c46400040110000c0a80001c0a800c7").unwrap();
    p.extend(udp_bytes());
    match parse(&p).unwrap().transport {
        Transport::Udp(udp) => assert_eq!(udp.dst_port, 53),
        other => panic!("expected udp, got {other:?}"),
    }
}

#[test]
fn parse_ignores_padding_after_total_length() {
    let mut p = syn_packet();
    p.extend([0; 6]);
    assert!(matches!(parse(&p).unwrap().transport, Transport::Tcp(_)));
}

#[test]
fn parse_starts_tcp_after_ip_options() {
    let mut p = syn_packet();
    p[0] = 0x46; // 24-byte header
    p[3] = 44;
    p.splice(20..20, [0x01; 4]); // 4 NOP options
    match parse(&p).unwrap().transport {
        Transport::Tcp(tcp) => assert_eq!(tcp.dst_port, 80),
        other => panic!("expected tcp, got {other:?}"),
    }
}

#[test]
fn parse_rejects_tcp_cut_by_total_length() {
    let mut p = syn_packet();
    p[3] = 30; // only 10 bytes for tcp
    assert!(parse(&p).is_err());
}

#[test]
fn parse_keeps_other_protocols() {
    let mut p = syn_packet();
    p[9] = 1; // icmp
    assert!(matches!(parse(&p).unwrap().transport, Transport::Other(1)));
}
