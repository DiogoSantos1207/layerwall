use crate::parser::TcpFlags;

//flag combinations a real tcp stack never sends:
//no ack (except syn and rst), xmas (fin+psh+urg), syn+fin, syn+rst
pub fn invalid_flags(flags: &TcpFlags) -> bool {
    //only syn and rst may come without ack, this also covers null
    let missing_ack = !flags.ack && !flags.syn && !flags.rst;
    let xmas = flags.fin && flags.psh && flags.urg;
    let syn_fin = flags.syn && flags.fin;
    let syn_rst = flags.syn && flags.rst;
    missing_ack || xmas || syn_fin || syn_rst
}

//one kind per packet, checked in this order
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    Rst,
    SynAck,
    Syn,
    Fin,
    Ack,
    Other,
}

pub fn kind(flags: &TcpFlags) -> Kind {
    if flags.rst {
        Kind::Rst
    } else if flags.syn && flags.ack {
        Kind::SynAck
    } else if flags.syn {
        Kind::Syn
    } else if flags.fin {
        Kind::Fin
    } else if flags.ack {
        Kind::Ack
    } else {
        Kind::Other
    }
}

#[cfg(test)]
mod tests;
