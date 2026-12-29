mod config;
mod input;
mod parser;
mod rules;
use config::Config;
use rules::Verdict;
use std::env;
use std::fs;
use std::process;

const CONFIG_PATH: &str = "layerwall.toml";

fn main() {
    let args: Vec<String> = env::args().collect();
    let usage = "usage: layerwall hex <hex>";

    //mode is the first argument
    match args.get(1).map(String::as_str) {
        Some("hex") if args.len() == 3 => {
            let config = load_config();
            run_hex(&args[2], &config);
        }
        _ => {
            eprintln!("{usage}");
            process::exit(1);
        }
    }
}

//stop if the config is missing or wrong, never run without it
fn load_config() -> Config {
    let text = match fs::read_to_string(CONFIG_PATH) {
        Ok(text) => text,
        Err(e) => {
            eprintln!("cannot read {CONFIG_PATH}: {e}");
            process::exit(1);
        }
    };
    match config::from_str(&text) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("bad config {CONFIG_PATH}: {e}");
            process::exit(1);
        }
    }
}

fn run_hex(hex: &str, config: &Config) {
    let bytes: Vec<u8> = match input::hex::readhex(hex) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("bad hex: {e}");
            process::exit(1);
        }
    };

    match parser::parse(&bytes) {
        Ok(packet) => {
            println!("{packet:#?}");
            println!("verdict: {:?}", rules::check(&packet, config));
        }
        //malformed or fragmented packets are dropped
        Err(e) => {
            println!("bad packet: {e}");
            println!("verdict: {:?}", Verdict::Drop);
        }
    }
}
