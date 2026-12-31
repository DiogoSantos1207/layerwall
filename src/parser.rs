use std::fmt;
use std::net::Ipv4Addr;

#[derive(Debug)]
pub struct Ipv4Header {
    pub version: u8,
    ihl: u8,
    total_length: u16,
    protocol: u8,
    ttl: u8,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
}

pub fn parse_ipv4_header(vec: &[u8]) -> Result<Ipv4Header, ParseError> {
    if vec.len() < 20 {
        return Err(ParseError::Ipv4TooShort { got: vec.len() });
    }
    let version = vec[0] >> 4;
    if version != 4 {
        return Err(ParseError::BadVersion(version));
    }
    let ihl = vec[0] & 0x0F;
    if !(5..=15).contains(&ihl) || usize::from(ihl) * 4 > vec.len() {
        return Err(ParseError::BadIhl {
            ihl,
            len: vec.len(),
        });
    }
    let total_length = u16::from_be_bytes([vec[2], vec[3]]);
    if total_length < 20
        || usize::from(total_length) > vec.len()
        || usize::from(ihl * 4) > usize::from(total_length)
    {
        return Err(ParseError::BadTotalLength {
            total_length,
            header_len: usize::from(ihl) * 4,
            len: vec.len(),
        });
    }
    let word = u16::from_be_bytes([vec[6], vec[7]]);
    let mf = (word >> 13) & 1;
    let frag_offset = word & 0x1FFF;
    let fragmented = mf == 1 || frag_offset != 0;
    if fragmented {
        return Err(ParseError::Fragmented);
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
#[derive(Debug, Clone, Copy, Default)]
pub struct TcpFlags {
    pub urg: bool,
    pub ack: bool,
    pub psh: bool,
    pub rst: bool,
    pub syn: bool,
    pub fin: bool,
}

#[derive(Debug)]
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    sequence_number: u32,
    acknowledgment_number: u32,
    data_offset: u8,
    pub flags: TcpFlags,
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

pub fn parse_tcp_header(data: &[u8]) -> Result<TcpHeader, ParseError> {
    if data.len() < 20 {
        return Err(ParseError::TcpTooShort { got: data.len() });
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
        return Err(ParseError::BadDataOffset {
            offset: data_offset,
            len: data.len(),
        });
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

#[derive(Debug)]
pub struct UdpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    length: u16,
}

pub fn parse_udp_header(data: &[u8]) -> Result<UdpHeader, ParseError> {
    //check amount of data received
    if data.len() < 8 {
        return Err(ParseError::UdpTooShort { got: data.len() });
    }
    let src_port: u16 = u16::from_be_bytes([data[0], data[1]]);
    let dst_port: u16 = u16::from_be_bytes([data[2], data[3]]);
    let length: u16 = u16::from_be_bytes([data[4], data[5]]);
    //length can't be smaller than the header or bigger than the bytes received
    if length < 8 || usize::from(length) > data.len() {
        return Err(ParseError::BadUdpLength {
            length,
            len: data.len(),
        });
    }
    Ok(UdpHeader {
        src_port,
        dst_port,
        length,
    })
}

#[derive(Debug)]
pub enum Transport {
    Tcp(TcpHeader),
    Udp(UdpHeader),
    Other(u8),
}

#[derive(Debug)]
pub struct Packet {
    pub ip: Ipv4Header,
    pub transport: Transport,
}

pub fn parse(bytes: &[u8]) -> Result<Packet, ParseError> {
    let ip = parse_ipv4_header(bytes)?;

    //payload: after ip header, up to total_length
    let start = usize::from(ip.ihl) * 4;
    let end = usize::from(ip.total_length);
    let payload = &bytes[start..end];

    //transport by protocol number
    let transport = match ip.protocol {
        6 => Transport::Tcp(parse_tcp_header(payload)?),
        17 => Transport::Udp(parse_udp_header(payload)?),
        other => Transport::Other(other),
    };

    Ok(Packet { ip, transport })
}
#[derive(Debug)]
pub enum ParseError {
    //ipv4
    Ipv4TooShort {
        got: usize,
    },
    BadVersion(u8),
    BadIhl {
        ihl: u8,
        len: usize,
    },
    BadTotalLength {
        total_length: u16,
        header_len: usize,
        len: usize,
    },
    Fragmented,
    //tcp
    TcpTooShort {
        got: usize,
    },
    BadDataOffset {
        offset: u8,
        len: usize,
    },
    //udp
    UdpTooShort {
        got: usize,
    },
    BadUdpLength {
        length: u16,
        len: usize,
    },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            ParseError::Ipv4TooShort { got } => write!(
                f,
                "ipv4 packet header too short, only {} bytes long, needed 20",
                got
            ),
            ParseError::BadVersion(version) => write!(f, "bad version: {}", version),
            ParseError::BadIhl { ihl, len } => write!(
                f,
                "minimum total words is 5, maximum 15, ihl indicates {}, and the packet has {} real words",
                ihl,
                len / 4
            ),
            ParseError::BadTotalLength {
                total_length,
                header_len,
                len,
            } => write!(
                f,
                "minimum total bytes is 20, packet total_length indicates {} and header length indicates {} and total real packet bytes are {}",
                total_length, header_len, len
            ),
            ParseError::Fragmented => write!(f, "fragmented packet, out of scope for now"),
            ParseError::TcpTooShort { got } => {
                write!(f, "tcpheader received has {}, required 20", got)
            }
            ParseError::BadDataOffset { offset, len } => write!(
                f,
                "data_offset indicates {}, minimum is 5 maximum is 15 and packet has {} real words",
                offset,
                len / 4
            ),
            ParseError::UdpTooShort { got } => {
                write!(f, "Minimum size for udp header is 8, got {}", got)
            }
            ParseError::BadUdpLength { length, len } => write!(
                f,
                "udp length indicates {}, minimum is 8 and packet has {} bytes",
                length, len
            ),
        }
    }
}
#[cfg(test)]
mod packet_tests;
