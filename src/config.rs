use crate::rules::{Rule, Verdict};
use serde::Deserialize;

//a missing section uses its default
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub general: General,
    #[serde(default)]
    pub origin_lockdown: OriginLockdown,
    //every [[rule]] block, in file order
    #[serde(rename = "rule", default)]
    pub rules: Vec<Rule>,
}

//default: accept when no rule matches
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct General {
    pub default_verdict: Verdict,
}

//default: off
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginLockdown {
    pub enabled: bool,
    pub ports: Vec<u16>,
}

pub fn from_str(text: &str) -> Result<Config, toml::de::Error> {
    toml::from_str(text)
}

#[cfg(test)]
mod tests;
