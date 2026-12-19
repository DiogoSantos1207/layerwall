mod input;
mod parser;
use std::env;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: layerwall <hex> <ip_header|tcp_header>");
        return;
    }
    let hex: &str = &args[1];
    let mode: &str = &args[2];

    let data: Vec<u8> = match input::hex::readhex(hex) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("bad hex: {e}");
            return;
        }
    };

    //for debug purposes: the hex must start at the header being parsed
    if mode == "ip_header" {
        match parser::parse_ipv4_header(&data) {
            Ok(header) => println!("{:#?}", header),
            Err(e) => eprintln!("bad ip header: {e}"),
        }
    } else if mode == "tcp_header" {
        match parser::parse_tcp_header(&data) {
            Ok(header) => println!("{:#?}", header),
            Err(e) => eprintln!("bad tcp header: {e}"),
        }
    } else {
        eprintln!("unknown mode: {mode}");
    }
}
