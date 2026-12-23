use crate::parser::{Packet, Transport};
use ipnet::Ipv4Net;

#[derive(Debug, PartialEq)]
pub enum Verdict {
    Accept,
    Drop,
}

#[derive(Debug, PartialEq)]
pub enum Proto {
    Tcp,
    Udp,
    Icmp,
}

//conditions set to None match anything
#[derive(Debug)]
pub struct Rule {
    pub action: Verdict,
    pub src: Option<Ipv4Net>,
    pub dst: Option<Ipv4Net>,
    pub proto: Option<Proto>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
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
