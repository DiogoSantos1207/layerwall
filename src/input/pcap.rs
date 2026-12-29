use std::fmt;

#[derive(Debug)]
pub enum PcapError {
    HeaderTooShort { got: usize },
    BadMagic([u8; 4]),
    BadLinkType(u32),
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
        }
    }
}

#[cfg(test)]
mod tests;
