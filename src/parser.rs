use std::net::Ipv4Addr;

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
    if ihl < 5 {
        return Err(format!("minimum total words is 5, ihl indicates {}", ihl));
    }
    let total_length = u16::from_be_bytes([vec[2], vec[3]]);
    if total_length < 20 {
        return Err(format!(
            "minimum total bytes is 20, total_length indicates {}",
            total_length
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
