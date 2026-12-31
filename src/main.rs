mod config;
mod conntrack;
mod input;
mod parser;
mod rules;
use config::Config;
use input::pcap::EthernetError;
use parser::{Packet, Transport};
use rules::Verdict;
use std::env;
use std::fs;
use std::process;

const CONFIG_PATH: &str = "layerwall.toml";

fn main() {
    let args: Vec<String> = env::args().collect();
    let usage = "usage: layerwall hex <hex> | layerwall pcap <file>";

    //mode is the first argument
    match args.get(1).map(String::as_str) {
        Some("hex") if args.len() == 3 => {
            let config = load_config();
            run_hex(&args[2], &config);
        }
        Some("pcap") if args.len() == 3 => {
            let config = load_config();
            run_pcap(&args[2], &config);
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

fn run_pcap(path: &str, config: &Config) {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("cannot read {path}: {e}");
            process::exit(1);
        }
    };
    let capture = match input::pcap::read_pcap(&bytes) {
        Ok(capture) => capture,
        Err(e) => {
            eprintln!("bad pcap {path}: {e}");
            process::exit(1);
        }
    };

    //one line per packet, numbers start at 1 like wireshark
    for (i, record) in capture.records.iter().enumerate() {
        let n = i + 1;
        let ip = match input::pcap::strip_ethernet(&record.data) {
            Ok(ip) => ip,
            Err(EthernetError::NotIpv4(ether_type)) => {
                println!("#{n:<3} skipped, not ipv4 ({ether_type:#06x})");
                continue;
            }
            Err(e) => {
                println!("#{n:<3} bad frame: {e}  {:?}", Verdict::Drop);
                continue;
            }
        };
        match parser::parse(ip) {
            Ok(packet) => {
                let verdict = rules::check(&packet, config);
                println!("#{n:<3} {:<44} {verdict:?}", summary(&packet));
            }
            Err(e) => println!("#{n:<3} bad packet: {e}  {:?}", Verdict::Drop),
        }
    }

    //file ended in the middle of a record
    if let Some(e) = capture.cut {
        eprintln!("warning: {e}");
    }
}

//src -> dst, ports if there are any, protocol
fn summary(packet: &Packet) -> String {
    let (src, dst) = (packet.ip.src, packet.ip.dst);
    match &packet.transport {
        Transport::Tcp(tcp) => format!("{src}:{} -> {dst}:{}  tcp", tcp.src_port, tcp.dst_port),
        Transport::Udp(udp) => format!("{src}:{} -> {dst}:{}  udp", udp.src_port, udp.dst_port),
        Transport::Other(1) => format!("{src} -> {dst}  icmp"),
        Transport::Other(proto) => format!("{src} -> {dst}  proto {proto}"),
    }
}
