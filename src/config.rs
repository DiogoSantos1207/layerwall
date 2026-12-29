use crate::rules::Rule;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct Config {
    //every [[rule]] block, in file order
    #[serde(rename = "rule", default)]
    pub rules: Vec<Rule>,
}

pub fn from_str(text: &str) -> Result<Config, toml::de::Error> {
    toml::from_str(text)
}

#[cfg(test)]
mod tests;
