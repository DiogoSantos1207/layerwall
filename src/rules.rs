use crate::config::Config;
use crate::parser::{Packet, Transport};
use ipnet::Ipv4Net;
use serde::Deserialize;
use std::net::Ipv4Addr;

//"accept" / "drop" in the config
#[derive(Debug, PartialEq, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    #[default]
    Accept,
    Drop,
}

//"tcp" / "udp" / "icmp" in the config
#[derive(Debug, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
    Icmp,
}

//conditions set to None match anything
//unknown keys give an error, ex: dst_prot instead of dst_port
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub action: Verdict,
    pub src: Option<Ipv4Net>,
    pub dst: Option<Ipv4Net>,
    pub proto: Option<Proto>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
}

//only tcp and udp have ports
fn ports(transport: &Transport) -> Option<(u16, u16)> {
    match transport {
        Transport::Tcp(tcp) => Some((tcp.src_port, tcp.dst_port)),
        Transport::Udp(udp) => Some((udp.src_port, udp.dst_port)),
        Transport::Other(_) => None,
    }
}

fn same_proto(proto: &Proto, transport: &Transport) -> bool {
    matches!(
        (proto, transport),
        (Proto::Tcp, Transport::Tcp(_))
            | (Proto::Udp, Transport::Udp(_))
            | (Proto::Icmp, Transport::Other(1))
    )
}

//every condition that is set must match
pub fn rule_matches(rule: &Rule, packet: &Packet) -> bool {
    //ips
    if let Some(net) = rule.src
        && !net.contains(&packet.ip.src)
    {
        return false;
    }
    if let Some(net) = rule.dst
        && !net.contains(&packet.ip.dst)
    {
        return false;
    }
    //protocol
    if let Some(proto) = &rule.proto
        && !same_proto(proto, &packet.transport)
    {
        return false;
    }
    //ports
    let ports = ports(&packet.transport);
    if let Some(port) = rule.src_port
        && ports.map(|(src, _)| src) != Some(port)
    {
        return false;
    }
    if let Some(port) = rule.dst_port
        && ports.map(|(_, dst)| dst) != Some(port)
    {
        return false;
    }
    true
}

//source addresses that a real packet never has
fn is_bogon(ip: Ipv4Addr) -> bool {
    let first = ip.octets()[0];
    //0/8 this network, 127/8 loopback, 224/4 multicast, 240/4 reserved
    //255.255.255.255 broadcast is inside 240/4
    first == 0 || first == 127 || first >= 224
}

const fn net(a: u8, b: u8, c: u8, d: u8, len: u8) -> Ipv4Net {
    Ipv4Net::new_assert(Ipv4Addr::new(a, b, c, d), len)
}

//from https://www.cloudflare.com/ips-v4, fixed list until v0.7
const CLOUDFLARE: [Ipv4Net; 15] = [
    net(173, 245, 48, 0, 20),
    net(103, 21, 244, 0, 22),
    net(103, 22, 200, 0, 22),
    net(103, 31, 4, 0, 22),
    net(141, 101, 64, 0, 18),
    net(108, 162, 192, 0, 18),
    net(190, 93, 240, 0, 20),
    net(188, 114, 96, 0, 20),
    net(197, 234, 240, 0, 22),
    net(198, 41, 128, 0, 17),
    net(162, 158, 0, 0, 15),
    net(104, 16, 0, 0, 13),
    net(104, 24, 0, 0, 14),
    net(172, 64, 0, 0, 13),
    net(131, 0, 72, 0, 22),
];

fn from_cloudflare(ip: Ipv4Addr) -> bool {
    CLOUDFLARE.iter().any(|net| net.contains(&ip))
}

//order: bogons, land, port 0, origin lockdown, rules (first match), default
pub fn check(packet: &Packet, config: &Config) -> Verdict {
    //bogons
    if is_bogon(packet.ip.src) {
        return Verdict::Drop;
    }
    //policy: same source and destination ip, any protocol
    //traffic from the network never looks like this, the land attack does
    if packet.ip.src == packet.ip.dst {
        return Verdict::Drop;
    }
    //protocol validity: port 0 is reserved
    //udp source port 0 is allowed, it means no reply is expected (rfc 768)
    let port_zero = match &packet.transport {
        Transport::Tcp(tcp) => tcp.src_port == 0 || tcp.dst_port == 0,
        Transport::Udp(udp) => udp.dst_port == 0,
        Transport::Other(_) => false,
    };
    if port_zero {
        return Verdict::Drop;
    }
    //origin lockdown, only for packets with ports
    let lockdown = &config.origin_lockdown;
    if lockdown.enabled
        && let Some((_, dst_port)) = ports(&packet.transport)
        && lockdown.ports.contains(&dst_port)
        && !from_cloudflare(packet.ip.src)
    {
        return Verdict::Drop;
    }
    //rules
    for rule in &config.rules {
        if rule_matches(rule, packet) {
            return rule.action;
        }
    }
    config.general.default_verdict
}

#[cfg(test)]
mod tests;
