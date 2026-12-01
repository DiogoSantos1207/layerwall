mod input;
use std::env;
use std::fmt;

pub struct HexData {
    values: Vec<u8>,
}
impl fmt::Display for HexData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.values {
            write!(f, "{:02x}", byte)?;
        }
        Ok(())
    }
}
fn main() {
    let args: Vec<String> = env::args().collect();
    let hex: &str = &args[1];
    match input::hex::readhex(hex) {
        Ok(vec) => println!("{}", HexData { values: vec }),
        Err(s) => println!("{}", s),
    };
}
