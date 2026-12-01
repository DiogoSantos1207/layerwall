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
