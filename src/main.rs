mod config;
mod input;
mod parser;
mod rules;
use std::env;
use std::process;

fn main() {
    let args: Vec<String> = env::args().collect();
    let usage = "usage: layerwall hex <hex>";

    //mode is the first argument
    match args.get(1).map(String::as_str) {
        Some("hex") if args.len() == 3 => run_hex(&args[2]),
        _ => {
            eprintln!("{usage}");
            process::exit(1);
        }
    }
}

fn run_hex(hex: &str) {
    let bytes: Vec<u8> = match input::hex::readhex(hex) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("bad hex: {e}");
            process::exit(1);
        }
    };

    match parser::parse(&bytes) {
        Ok(packet) => println!("{:#?}", packet),
        Err(e) => {
            eprintln!("bad packet: {e}");
            process::exit(1);
        }
    }
}
