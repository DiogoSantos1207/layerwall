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
