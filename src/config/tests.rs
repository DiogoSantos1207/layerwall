use super::*;
use crate::rules::{Proto, Verdict};

#[test]
fn loads_the_example_config() {
    let config = from_str(include_str!("../../layerwall.toml")).unwrap();
    assert_eq!(config.rules.len(), 3);

    //telnet
    let telnet = &config.rules[0];
    assert_eq!(telnet.action, Verdict::Drop);
    assert_eq!(telnet.proto, Some(Proto::Tcp));
    assert_eq!(telnet.dst_port, Some(23));

    //attacker
    let attacker = &config.rules[1];
    assert_eq!(attacker.src, Some("10.0.0.66/32".parse().unwrap()));

    //dns, keeps file order
    assert_eq!(config.rules[2].action, Verdict::Accept);

    //sections
    assert_eq!(config.general.default_verdict, Verdict::Accept);
    assert!(config.origin_lockdown.enabled);
    assert_eq!(config.origin_lockdown.ports, vec![80, 443]);
}

#[test]
fn missing_sections_use_defaults() {
    let config = from_str("").unwrap();
    assert_eq!(config.general.default_verdict, Verdict::Accept);
    assert!(!config.origin_lockdown.enabled);
}

#[test]
fn reads_default_drop() {
    let config = from_str("[general]\ndefault_verdict = \"drop\"\n").unwrap();
    assert_eq!(config.general.default_verdict, Verdict::Drop);
}

#[test]
fn rejects_unknown_section() {
    //[[rules]] instead of [[rule]]
    assert!(from_str("[[rules]]\naction = \"drop\"\n").is_err());
}

#[test]
fn missing_keys_are_none() {
    let config = from_str("[[rule]]\naction = \"drop\"\n").unwrap();
    let rule = &config.rules[0];
    assert_eq!(rule.src, None);
    assert_eq!(rule.dst, None);
    assert_eq!(rule.proto, None);
    assert_eq!(rule.src_port, None);
    assert_eq!(rule.dst_port, None);
}

#[test]
fn empty_file_has_no_rules() {
    assert!(from_str("").unwrap().rules.is_empty());
}

#[test]
fn rejects_bad_values() {
    //port too big for u16
    assert!(from_str("[[rule]]\naction = \"drop\"\ndst_port = 99999\n").is_err());
    //unknown verdict
    assert!(from_str("[[rule]]\naction = \"maybe\"\n").is_err());
    //not a cidr
    assert!(from_str("[[rule]]\naction = \"drop\"\nsrc = \"10.0.0\"\n").is_err());
}

#[test]
fn action_is_required() {
    assert!(from_str("[[rule]]\ndst_port = 23\n").is_err());
}

#[test]
fn rejects_typo_keys() {
    assert!(from_str("[[rule]]\naction = \"drop\"\ndst_prot = 23\n").is_err());
}
