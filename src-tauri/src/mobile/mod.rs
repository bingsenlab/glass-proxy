pub mod adb;
pub mod ios_sim;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IosSimulatorDevice {
    pub udid: String,
    pub name: String,
    pub runtime: String,
    pub state: String,
    pub is_booted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IosSimulatorList {
    pub supported: bool,
    pub available: bool,
    pub devices: Vec<IosSimulatorDevice>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdbDevice {
    pub serial: String,
    pub state: String,
    pub model: Option<String>,
    pub device: Option<String>,
    pub current_proxy: Option<String>,
    #[serde(default)]
    pub proxy_unknown: bool,
    pub reverse_ports: Vec<u16>,
    #[serde(default)]
    pub owned_reverse_ports: Vec<u16>,
    #[serde(default)]
    pub reverse_unknown: bool,
    #[serde(default)]
    pub external_reverse_ports: Vec<u16>,
    #[serde(default)]
    pub managed_by_glass: bool,
    #[serde(default)]
    pub proxy_managed_by_glass: bool,
    #[serde(default)]
    pub auto_reverse_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum AdbProxyActionOutcome {
    Restored { proxy: String },
    Cleared,
    Unverified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdbDeviceList {
    pub available: bool,
    pub adb_path: Option<String>,
    pub devices: Vec<AdbDevice>,
    pub error: Option<String>,
    #[serde(default)]
    pub probe_skipped: bool,
    #[serde(default)]
    pub availability_unverified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_outcome: Option<AdbProxyActionOutcome>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidCertExportResult {
    pub hash: String,
    pub filename: String,
    pub exported_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdbCertPushResult {
    pub remote_path: String,
    pub settings_opened: bool,
}
