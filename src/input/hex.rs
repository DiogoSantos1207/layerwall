use std::fmt;
pub struct HexData {
    pub values: Vec<u8>,
}
impl fmt::Display for HexData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.values {
            write!(f, "{:02x}", byte)?;
        }
        Ok(())
    }
}
pub fn readhex(hex: &str) -> Result<Vec<u8>, String> {
    //ignore whitespace at the ends (e.g. newline from a file)
    let hex = hex.trim();
    //non-ascii chars take more than one byte, slicing them would panic
    if !hex.is_ascii() {
        return Err("hex must be ascii".to_string());
    }
    if hex.len() % 2 != 0 {
        return Err(format!(
            "hex must have an even number of digits, got {}",
            hex.len()
        ));
    }
    let mut vec: Vec<u8> = Vec::new();
    for n in 0..(hex.len() / 2) {
        let slice = &hex[2 * n..2 * n + 2];
        let byte = match u8::from_str_radix(slice, 16) {
            Ok(b) => b,
            Err(e) => return Err(e.to_string()),
        };
        vec.push(byte);
    }
    Ok(vec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_bytes() {
        assert_eq!(readhex("4500ff").unwrap(), [0x45, 0x00, 0xff]);
    }

    #[test]
    fn ignores_whitespace_at_the_ends() {
        assert_eq!(readhex(" 4500\n").unwrap(), [0x45, 0x00]);
    }

    #[test]
    fn rejects_odd_length() {
        assert!(readhex("450").is_err());
    }

    #[test]
    fn rejects_non_ascii_without_panic() {
        assert!(readhex("aé").is_err());
    }

    #[test]
    fn rejects_non_hex_digits() {
        assert!(readhex("zz").is_err());
        assert!(readhex("45 00").is_err());
    }

    #[test]
    fn empty_is_no_bytes() {
        assert_eq!(readhex("").unwrap(), Vec::<u8>::new());
    }
}
