use super::*;
use crate::input::pcap::{read_pcap, strip_ethernet};
use crate::parser::{Transport, parse};

//flags from a list of names, ex: flags(&["syn", "ack"])
fn flags(names: &[&str]) -> TcpFlags {
    let mut f = TcpFlags::default();
    for name in names {
        match *name {
            "urg" => f.urg = true,
            "ack" => f.ack = true,
            "psh" => f.psh = true,
            "rst" => f.rst = true,
            "syn" => f.syn = true,
            "fin" => f.fin = true,
            other => panic!("unknown flag {other}"),
        }
    }
    f
}

//tcp flags of every packet in curl.pcap
fn curl_flags() -> Vec<TcpFlags> {
    let bytes = include_bytes!("../../tests/fixtures/curl.pcap");
    let mut all = Vec::new();
    for record in read_pcap(bytes).unwrap().records {
        let packet = parse(strip_ethernet(&record.data).unwrap()).unwrap();
        if let Transport::Tcp(tcp) = packet.transport {
            all.push(tcp.flags);
        }
    }
    all
}

//invalid_flags

#[test]
fn null_is_invalid() {
    assert!(invalid_flags(&flags(&[])));
}

#[test]
fn xmas_is_invalid() {
    assert!(invalid_flags(&flags(&["fin", "psh", "urg"])));
    assert!(invalid_flags(&flags(&["fin", "psh", "urg", "ack"]))); // still xmas
}

#[test]
fn syn_fin_and_syn_rst_are_invalid() {
    assert!(invalid_flags(&flags(&["syn", "fin"])));
    assert!(invalid_flags(&flags(&["syn", "rst"])));
    assert!(invalid_flags(&flags(&["syn", "fin", "ack"])));
}

#[test]
fn fin_rst_is_invalid() {
    assert!(invalid_flags(&flags(&["fin", "rst"])));
    assert!(invalid_flags(&flags(&["fin", "rst", "ack"])));
}

#[test]
fn missing_ack_is_invalid() {
    for names in [
        &["fin"][..], // nmap -sF
        &["psh"],
        &["urg"],
        &["psh", "urg"],
    ] {
        assert!(invalid_flags(&flags(names)), "{names:?}");
    }
}

#[test]
fn normal_flags_are_valid() {
    for names in [
        &["syn"][..],
        &["syn", "ack"],
        &["ack"],
        &["psh", "ack"],
        &["fin", "ack"],
        &["rst"],
        &["rst", "ack"],
        &["fin", "psh", "ack"], // fin with data, no urg: not xmas
    ] {
        assert!(!invalid_flags(&flags(names)), "{names:?}");
    }
}

#[test]
fn every_curl_packet_is_valid() {
    for f in curl_flags() {
        assert!(!invalid_flags(&f), "{f:?}");
    }
}

//classify

#[test]
fn kinds() {
    let kind = |names: &[&str]| classify(&flags(names)).unwrap();
    assert_eq!(kind(&["syn"]), Kind::Syn);
    assert_eq!(kind(&["syn", "ack"]), Kind::SynAck);
    assert_eq!(kind(&["ack"]), Kind::Ack);
    assert_eq!(kind(&["psh", "ack"]), Kind::Ack); // data
    assert_eq!(kind(&["fin", "ack"]), Kind::Fin);
    assert_eq!(kind(&["rst"]), Kind::Rst);
    assert_eq!(kind(&["rst", "ack"]), Kind::Rst);
}

#[test]
fn invalid_flags_get_no_kind() {
    for names in [
        &[][..],
        &["psh"],
        &["fin"],
        &["syn", "fin"],
        &["fin", "rst", "ack"],
    ] {
        assert_eq!(
            classify(&flags(names)),
            Err(DropReason::InvalidFlags),
            "{names:?}"
        );
    }
}

#[test]
fn curl_kinds_in_order() {
    let kinds: Vec<Kind> = curl_flags().iter().map(|f| classify(f).unwrap()).collect();
    assert_eq!(kinds.len(), 27); // 31 packets, 4 of them icmp
    assert_eq!(&kinds[..3], &[Kind::Syn, Kind::SynAck, Kind::Ack]);
    assert_eq!(&kinds[24..], &[Kind::Fin, Kind::Fin, Kind::Ack]);
}
