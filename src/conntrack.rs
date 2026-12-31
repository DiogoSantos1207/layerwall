use crate::parser::TcpFlags;

//why conntrack dropped a packet
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DropReason {
    //protocol validity: flags a real tcp stack never sends
    InvalidFlags,
}

//protocol validity, flags a real tcp stack never sends:
//no ack (except syn and rst), xmas (fin+psh+urg), syn+fin, syn+rst, fin+rst
fn invalid_flags(flags: &TcpFlags) -> bool {
    //only syn and rst may come without ack, this also covers null
    let missing_ack = !flags.ack && !flags.syn && !flags.rst;
    let xmas = flags.fin && flags.psh && flags.urg;
    let syn_fin = flags.syn && flags.fin;
    let syn_rst = flags.syn && flags.rst;
    //close and abort at the same time
    let fin_rst = flags.fin && flags.rst;
    missing_ack || xmas || syn_fin || syn_rst || fin_rst
}

//one kind per packet
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    Rst,
    SynAck,
    Syn,
    Fin,
    Ack,
}

//flags are checked first, so an invalid packet never gets a kind
pub fn classify(flags: &TcpFlags) -> Result<Kind, DropReason> {
    if invalid_flags(flags) {
        return Err(DropReason::InvalidFlags);
    }
    //checked in this order, after the check every fin and ack packet has ack
    let kind = if flags.rst {
        Kind::Rst
    } else if flags.syn && flags.ack {
        Kind::SynAck
    } else if flags.syn {
        Kind::Syn
    } else if flags.fin {
        Kind::Fin
    } else {
        Kind::Ack
    };
    Ok(kind)
}

#[cfg(test)]
mod tests;
