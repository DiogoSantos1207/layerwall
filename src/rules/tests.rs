use super::*;
use crate::input::hex::readhex;
use crate::parser::parse;

fn fixture(hex: &str) -> Packet {
    parse(&readhex(hex).unwrap()).unwrap()
}

// 192.168.1.73:62982 -> 1.1.1.1:443, tcp syn
fn syn() -> Packet {
    fixture(include_str!("../../tests/fixtures/tcp_syn.hex"))
}

// 192.168.1.73:55522 -> 1.1.1.1:53, udp
fn dns() -> Packet {
    fixture(include_str!("../../tests/fixtures/udp_dns.hex"))
}

// 192.168.1.73 -> 1.1.1.1, icmp echo request
fn ping() -> Packet {
    fixture(include_str!("../../tests/fixtures/icmp_ping.hex"))
}

// no conditions: matches everything
fn any() -> Rule {
    Rule {
        action: Verdict::Drop,
        src: None,
        dst: None,
        proto: None,
        src_port: None,
        dst_port: None,
    }
}

fn net(cidr: &str) -> Option<Ipv4Net> {
    Some(cidr.parse().unwrap())
}

#[test]
fn empty_rule_matches_everything() {
    assert!(rule_matches(&any(), &syn()));
    assert!(rule_matches(&any(), &dns()));
    assert!(rule_matches(&any(), &ping()));
}

#[test]
fn src_and_dst_cidr() {
    let lan = Rule {
        src: net("192.168.0.0/16"),
        ..any()
    };
    let other = Rule {
        src: net("10.0.0.0/8"),
        ..any()
    };
    let exact = Rule {
        dst: net("1.1.1.1/32"),
        ..any()
    };
    assert!(rule_matches(&lan, &syn()));
    assert!(!rule_matches(&other, &syn()));
    assert!(rule_matches(&exact, &syn()));
}

#[test]
fn proto() {
    let tcp = Rule {
        proto: Some(Proto::Tcp),
        ..any()
    };
    let udp = Rule {
        proto: Some(Proto::Udp),
        ..any()
    };
    let icmp = Rule {
        proto: Some(Proto::Icmp),
        ..any()
    };
    assert!(rule_matches(&tcp, &syn()) && !rule_matches(&tcp, &dns()));
    assert!(rule_matches(&udp, &dns()) && !rule_matches(&udp, &syn()));
    assert!(rule_matches(&icmp, &ping()) && !rule_matches(&icmp, &syn()));
}

#[test]
fn ports_on_tcp_and_udp() {
    let https = Rule {
        dst_port: Some(443),
        ..any()
    };
    let dns_port = Rule {
        dst_port: Some(53),
        ..any()
    };
    let client = Rule {
        src_port: Some(62982),
        ..any()
    };
    assert!(rule_matches(&https, &syn()) && !rule_matches(&https, &dns()));
    assert!(rule_matches(&dns_port, &dns()));
    assert!(rule_matches(&client, &syn()));
}

#[test]
fn port_rule_never_matches_icmp() {
    let https = Rule {
        dst_port: Some(443),
        ..any()
    };
    assert!(!rule_matches(&https, &ping()));
}

#[test]
fn all_conditions_must_match() {
    let rule = Rule {
        src: net("192.168.0.0/16"),
        proto: Some(Proto::Tcp),
        dst_port: Some(443),
        ..any()
    };
    assert!(rule_matches(&rule, &syn()));
    let wrong_port = Rule {
        dst_port: Some(80),
        ..rule
    };
    assert!(!rule_matches(&wrong_port, &syn()));
}

#[test]
fn telnet_rule() {
    assert!(!rule_matches(&tcp_port_23(), &syn())); // 443, not 23
}
