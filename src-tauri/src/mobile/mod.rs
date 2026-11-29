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
    pub reverse_ports: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdbDeviceList {
    pub available: bool,
    pub adb_path: Option<String>,
    pub devices: Vec<AdbDevice>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidCertExportResult {
    pub hash: String,
    pub filename: String,
    pub exported_path: String,
}
