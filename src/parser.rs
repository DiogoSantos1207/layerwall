use std::net::Ipv4Addr;

#[derive(Debug)]
pub struct Ipv4Header {
    pub version: u8,
    ihl: u8,
    total_length: u16,
    protocol: u8,
    ttl: u8,
    src: Ipv4Addr,
    dst: Ipv4Addr,
}

pub fn parse_ipv4_header(vec: &[u8]) -> Result<Ipv4Header, String> {
    if vec.len() < 20 {
        return Err(format!(
            "ipv4 packet header too short, only {} bytes long, needed 20",
            vec.len(),
        ));
    }
    let version = vec[0] >> 4;
    if version != 4 {
        return Err(format!("bad version: {}", version));
    }
    let ihl = vec[0] & 0x0F;
    if !(5..=15).contains(&ihl) || usize::from(ihl) * 4 > vec.len() {
        return Err(format!(
            "minimum total words is 5, maximum 15, ihl indicates {}, and the packet has {} real words",
            ihl,
            (vec.len() / 4)
        ));
    }
    let total_length = u16::from_be_bytes([vec[2], vec[3]]);
    if total_length < 20
        || usize::from(total_length) > vec.len()
        || usize::from(ihl * 4) > usize::from(total_length)
    {
        return Err(format!(
            "minimum total bytes is 20, packet total_length indicates {} and header length indicates {} and total real packet bytes are {}",
            total_length,
            ihl * 4,
            vec.len(),
        ));
    }
    let word = u16::from_be_bytes([vec[6], vec[7]]);
    let mf = (word >> 13) & 1;
    let frag_offset = word & 0x1FFF;
    let fragmented = mf == 1 || frag_offset != 0;
    if fragmented {
        return Err("fragmented byte, out of scope for now".to_string());
    }
    let ttl = vec[8];
    let protocol = vec[9];
    let src = Ipv4Addr::from([vec[12], vec[13], vec[14], vec[15]]);
    let dst = Ipv4Addr::from([vec[16], vec[17], vec[18], vec[19]]);
    Ok(Ipv4Header {
        version,
        ihl,
        total_length,
        protocol,
        ttl,
        src,
        dst,
    })
}
#[derive(Debug)]
struct TcpFlags {
    urg: bool,
    ack: bool,
    psh: bool,
    rst: bool,
    syn: bool,
    fin: bool,
}

#[derive(Debug)]
pub struct TcpHeader {
    src_port: u16,
    dst_port: u16,
    sequence_number: u32,
    acknowledgment_number: u32,
    data_offset: u8,
    flags: TcpFlags,
    window: u16,
}
fn create_tcp_flag_struct(slice: &u8) -> TcpFlags {
    let urg: bool = ((slice << 2) >> 7) == 0x01;
    let ack: bool = ((slice << 3) >> 7) == 0x01;
    let psh: bool = ((slice << 4) >> 7) == 0x01;
    let rst: bool = ((slice << 5) >> 7) == 0x01;
    let syn: bool = ((slice << 6) >> 7) == 0x01;
    let fin: bool = ((slice << 7) >> 7) == 0x01;

    TcpFlags {
        urg,
        ack,
        psh,
        rst,
        syn,
        fin,
    }
}

pub fn parse_tcp_header(data: &[u8]) -> Result<TcpHeader, String> {
    if data.len() < 20 {
        return Err(format!(
            "tcpheader received has {}, required 20",
            data.len()
        ));
    }
    //ports
    let src_port: u16 = u16::from_be_bytes([data[0], data[1]]);
    let dst_port: u16 = u16::from_be_bytes([data[2], data[3]]);
    //sequence_number
    let sequence_number: u32 = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    //acknowledgment_number
    let acknowledgment_number: u32 = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
    //data offset
    let data_offset: u8 = data[12] >> 4;
    if !(5..=15).contains(&data_offset) || usize::from(data_offset * 4) > data.len() {
        return Err(format!(
            "data_offset indicates {}, minimum is 5 maximum is 15 and packet has {} real words",
            data_offset,
            data.len() / 4,
        ));
    }

    //reserved bits
    //let reserved_bits: u8 = (data[12] << 4) >> 4;
    //flags builder
    let flags: TcpFlags = create_tcp_flag_struct(&data[13]);

    //window bits
    let window: u16 = u16::from_be_bytes([data[14], data[15]]);
    //return tcpheader object
    Ok(TcpHeader {
        src_port,
        dst_port,
        sequence_number,
        acknowledgment_number,
        data_offset,
        flags,
        window,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::hex::readhex;

    #[test]
    fn syn_sets_only_syn() {
        let bytes = readhex("3039005000000001000000005002faf000000000").unwrap();
        let tcp = parse_tcp_header(&bytes).unwrap();
        assert!(tcp.flags.syn);
        assert!(!tcp.flags.ack);
    }

    #[test]
    fn rejects_offset_too_small() {
        let bytes = readhex("3039005000000001000000004002faf000000000").unwrap();
        assert!(parse_tcp_header(&bytes).is_err());
    }
}

#[cfg(test)]
mod packet_tests;
