use crate::parser::{Packet, Transport};
use ipnet::Ipv4Net;
use serde::Deserialize;

//"accept" / "drop" in the config
#[derive(Debug, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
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

pub fn tcp_port_23() -> Rule {
    Rule {
        action: Verdict::Drop,
        src: None,
        dst: None,
        proto: Some(Proto::Tcp),
        src_port: None,
        dst_port: Some(23),
    }
}

#[cfg(test)]
mod tests;
