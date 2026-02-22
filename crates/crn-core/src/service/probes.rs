use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct ProbeDatabase {
    pub probes: Vec<Probe>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Probe {
    pub name: String,
    pub protocol: String,
    #[serde(default)]
    pub send: String,
    #[serde(default = "default_rarity")]
    pub rarity: u8,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub matches: Vec<MatchRule>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MatchRule {
    pub service: String,
    pub pattern: String,
    #[serde(default)]
    pub product_group: Option<usize>,
    #[serde(default)]
    pub version_group: Option<usize>,
    #[serde(default)]
    pub info_group: Option<usize>,
}

fn default_rarity() -> u8 {
    5
}

impl ProbeDatabase {
    pub fn load() -> Result<Self, String> {
        let toml_str = include_str!("../../../../data/service-probes.toml");
        toml::from_str(toml_str).map_err(|e| format!("Failed to parse service probes: {e}"))
    }

    pub fn get_probes_for_port(&self, port: u16) -> Vec<&Probe> {
        let mut probes: Vec<&Probe> = self
            .probes
            .iter()
            .filter(|p| p.ports.is_empty() || p.ports.contains(&port))
            .collect();
        probes.sort_by_key(|p| p.rarity);
        probes
    }
}
