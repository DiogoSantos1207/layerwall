use std::fmt;

#[derive(Debug)]
pub enum PcapError {
    HeaderTooShort {
        got: usize,
    },
    BadMagic([u8; 4]),
    BadLinkType(u32),
    //packet counts from 1
    RecordTooShort {
        packet: usize,
        needed: usize,
        got: usize,
    },
}

#[derive(Debug)]
pub enum EthernetError {
    TooShort { got: usize },
    //the number corresponding to the type (0x86dd for IPV6)
    NotIpv4(u16),
}

//one captured packet
#[derive(Debug)]
pub struct Record {
    pub ts_sec: u32,
    pub ts_usec: u32,
    pub data: Vec<u8>,
}

//records before the cut are kept, cut says where the file ended early
#[derive(Debug)]
pub struct Capture {
    pub records: Vec<Record>,
    pub cut: Option<PcapError>,
}

//pcap numbers use the byte order of the computer that made the capture
#[derive(Debug, Clone, Copy, PartialEq)]
enum ByteOrder {
    Little,
    Big,
}

fn read_u32(order: ByteOrder, bytes: &[u8], at: usize) -> u32 {
    let four = [bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]];
    match order {
        ByteOrder::Little => u32::from_le_bytes(four),
        ByteOrder::Big => u32::from_be_bytes(four),
    }
}

//ethernet header, 14 bytes: dst mac, src mac, type
pub fn strip_ethernet(frame: &[u8]) -> Result<&[u8], EthernetError> {
    if frame.len() < 14 {
        return Err(EthernetError::TooShort { got: frame.len() });
    }
    //type, network byte order
    let ether_type = u16::from_be_bytes([frame[12], frame[13]]);
    if ether_type != 0x0800 {
        return Err(EthernetError::NotIpv4(ether_type));
    }
    Ok(&frame[14..])
}

//global header, 24 bytes: magic, version, unused, snaplen, link type
fn read_global_header(bytes: &[u8]) -> Result<ByteOrder, PcapError> {
    if bytes.len() < 24 {
        return Err(PcapError::HeaderTooShort { got: bytes.len() });
    }
    //magic
    let order = match bytes[0..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] => ByteOrder::Little,
        [0xa1, 0xb2, 0xc3, 0xd4] => ByteOrder::Big,
        _ => {
            let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
            return Err(PcapError::BadMagic(magic));
        }
    };
    //link type, 1 = ethernet
    let link_type = read_u32(order, bytes, 20);
    if link_type != 1 {
        return Err(PcapError::BadLinkType(link_type));
    }
    Ok(order)
}

//global header, then records until the end of the file
pub fn read_pcap(bytes: &[u8]) -> Result<Capture, PcapError> {
    let order = read_global_header(bytes)?;
    let mut records = Vec::new();
    let mut cut = None;
    let mut at = 24;

    while at < bytes.len() {
        let packet = records.len() + 1;
        //record header, 16 bytes: ts_sec, ts_usec, incl_len, orig_len
        let left = bytes.len() - at;
        if left < 16 {
            cut = Some(PcapError::RecordTooShort {
                packet,
                needed: 16,
                got: left,
            });
            break;
        }
        let ts_sec = read_u32(order, bytes, at);
        let ts_usec = read_u32(order, bytes, at + 4);
        let incl_len = read_u32(order, bytes, at + 8) as usize;
        at += 16;

        //packet bytes
        let left = bytes.len() - at;
        if left < incl_len {
            cut = Some(PcapError::RecordTooShort {
                packet,
                needed: incl_len,
                got: left,
            });
            break;
        }
        records.push(Record {
            ts_sec,
            ts_usec,
            data: bytes[at..at + incl_len].to_vec(),
        });
        at += incl_len;
    }
    Ok(Capture { records, cut })
}

impl fmt::Display for PcapError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            PcapError::HeaderTooShort { got } => {
                write!(f, "pcap header too short, got {got} bytes, needed 24")
            }
            PcapError::BadMagic(magic) => {
                write!(
                    f,
                    "not a pcap file, magic is {magic:02x?} (pcapng is not supported)"
                )
            }
            PcapError::BadLinkType(link_type) => {
                write!(
                    f,
                    "link type {link_type} is not supported, only 1 (ethernet)"
                )
            }
            PcapError::RecordTooShort {
                packet,
                needed,
                got,
            } => write!(
                f,
                "packet {packet} is cut short, needed {needed} bytes, got {got}"
            ),
        }
    }
}

impl fmt::Display for EthernetError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            EthernetError::TooShort { got } => {
                write!(f, "ethernet header too short, got {got} bytes, needed 14")
            }
            EthernetError::NotIpv4(ether_type) => {
                write!(f, "not ipv4, ethernet type is {ether_type:#06x}")
            }
        }
    }
}

#[cfg(test)]
mod tests;
