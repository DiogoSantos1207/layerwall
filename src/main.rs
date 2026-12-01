mod input;
mod parser;
use input::hex::HexData;
use std::env;

fn main() {
    let args: Vec<String> = env::args().collect();
    let hex: &str = &args[1];
    match input::hex::readhex(hex) {
        Ok(vec) => println!("{}", HexData { values: vec }),
        Err(s) => println!("{}", s),
    };
}
