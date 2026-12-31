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

fn config(text: &str) -> Config {
    crate::config::from_str(text).unwrap()
}

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

const LOCKDOWN: &str = "[origin_lockdown]\nenabled = true\nports = [80, 443]\n";

#[test]
fn bogon_sources_are_dropped() {
    for src in [
        "0.1.2.3",
        "127.0.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
    ] {
        let mut packet = syn();
        packet.ip.src = ip(src);
        assert_eq!(check(&packet, &config("")), Verdict::Drop, "{src}");
    }
}

#[test]
fn bogon_edges() {
    assert!(!is_bogon(ip("1.0.0.0")));
    assert!(!is_bogon(ip("126.255.255.255")));
    assert!(!is_bogon(ip("128.0.0.0")));
    assert!(!is_bogon(ip("223.255.255.255")));
    assert!(!is_bogon(ip("10.0.0.1"))); // private is not a bogon
}

#[test]
fn lockdown_drops_direct_web_traffic() {
    assert_eq!(check(&syn(), &config(LOCKDOWN)), Verdict::Drop);
}

#[test]
fn lockdown_accepts_cloudflare() {
    let mut packet = syn();
    packet.ip.src = ip("162.158.1.1");
    assert_eq!(check(&packet, &config(LOCKDOWN)), Verdict::Accept);
}

#[test]
fn lockdown_ignores_other_ports_and_icmp() {
    assert_eq!(check(&dns(), &config(LOCKDOWN)), Verdict::Accept); // port 53
    assert_eq!(check(&ping(), &config(LOCKDOWN)), Verdict::Accept); // no ports
}

#[test]
fn lockdown_off() {
    assert_eq!(check(&syn(), &config("")), Verdict::Accept);
}

#[test]
fn rules_cannot_skip_lockdown() {
    let text = format!("{LOCKDOWN}[[rule]]\naction = \"accept\"\n");
    assert_eq!(check(&syn(), &config(&text)), Verdict::Drop);
}

#[test]
fn first_match_wins() {
    let drop_first = "[[rule]]\naction = \"drop\"\ndst_port = 443\n\
                      [[rule]]\naction = \"accept\"\n";
    let accept_first = "[[rule]]\naction = \"accept\"\n\
                        [[rule]]\naction = \"drop\"\ndst_port = 443\n";
    assert_eq!(check(&syn(), &config(drop_first)), Verdict::Drop);
    assert_eq!(check(&syn(), &config(accept_first)), Verdict::Accept);
}

#[test]
fn default_verdict_when_nothing_matches() {
    let text = "[general]\ndefault_verdict = \"drop\"\n\
                [[rule]]\naction = \"accept\"\ndst_port = 22\n";
    assert_eq!(check(&syn(), &config(text)), Verdict::Drop);
    assert_eq!(check(&syn(), &config("")), Verdict::Accept);
}

#[test]
fn example_config() {
    let config = config(include_str!("../../layerwall.toml"));
    assert_eq!(check(&dns(), &config), Verdict::Accept); // lan dns rule
    assert_eq!(check(&syn(), &config), Verdict::Drop); // 443, not cloudflare
}

#[test]
fn land_attack_is_dropped() {
    let mut packet = syn();
    packet.ip.dst = packet.ip.src;
    assert_eq!(check(&packet, &config("")), Verdict::Drop);
}

#[test]
fn port_zero_is_dropped() {
    let mut tcp_src = syn();
    if let Transport::Tcp(tcp) = &mut tcp_src.transport {
        tcp.src_port = 0;
    }
    let mut udp_dst = dns();
    if let Transport::Udp(udp) = &mut udp_dst.transport {
        udp.dst_port = 0;
    }
    assert_eq!(check(&tcp_src, &config("")), Verdict::Drop);
    assert_eq!(check(&udp_dst, &config("")), Verdict::Drop);
}

#[test]
fn ping_has_no_ports_so_port_zero_skips_it() {
    assert_eq!(check(&ping(), &config("")), Verdict::Accept);
}

#[test]
fn udp_source_port_zero_is_allowed() {
    let mut packet = dns();
    if let Transport::Udp(udp) = &mut packet.transport {
        udp.src_port = 0;
    }
    assert_eq!(check(&packet, &config("")), Verdict::Accept);
}

#[test]
fn tcp_destination_port_zero_is_dropped() {
    let mut packet = syn();
    if let Transport::Tcp(tcp) = &mut packet.transport {
        tcp.dst_port = 0;
    }
    assert_eq!(check(&packet, &config("")), Verdict::Drop);
}
