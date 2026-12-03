import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import type {
  AdbDeviceList,
  AndroidCertExportResult,
  AppSettings,
  CaCertStatus,
  EngineConnectionInfo,
  ExportCaBundleResult,
  ImportCaBundleResult,
  IosSimulatorList,
  LanInterface,
  PlatformInfo,
  SavedAttachmentResult,
  SyncTrayStateArgs,
  SystemProxyStatus,
  UpdateAppSettingsArgs,
  UpdateAppSettingsResult,
  UpstreamTestResult,
} from "@/types/ipc";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export async function getEngineConnection(): Promise<EngineConnectionInfo> {
  return invoke<EngineConnectionInfo>("get_engine_connection");
}

export async function restartEngine(args: {
  proxyPort?: number;
  listenLan?: boolean;
  upstreamProxy?: string | null;
  upstreamAuth?: string | null;
  clearUpstream?: boolean;
}): Promise<EngineConnectionInfo> {
  return invoke<EngineConnectionInfo>("restart_engine", { args });
}

export async function testUpstreamProxy(upstreamUrl: string): Promise<UpstreamTestResult> {
  return invoke<UpstreamTestResult>("test_upstream_proxy", { upstreamUrl });
}

export async function getSystemProxyStatus(): Promise<SystemProxyStatus> {
  return invoke<SystemProxyStatus>("get_system_proxy_status");
}

export async function toggleSystemProxy(enabled: boolean): Promise<SystemProxyStatus> {
  return invoke<SystemProxyStatus>("toggle_system_proxy", { enabled });
}

export async function getCaCertStatus(): Promise<CaCertStatus> {
  return invoke<CaCertStatus>("get_ca_cert_status");
}

export async function installCaCert(): Promise<CaCertStatus> {
  return invoke<CaCertStatus>("install_ca_cert");
}

export async function revealCaCert(): Promise<void> {
  return invoke<void>("reveal_ca_cert");
}

export async function exportCaBundle(locale?: string): Promise<ExportCaBundleResult> {
  return invoke<ExportCaBundleResult>("export_ca_bundle", { locale });
}

export async function importCaBundle(locale?: string): Promise<ImportCaBundleResult> {
  return invoke<ImportCaBundleResult>("import_ca_bundle", { locale });
}

export async function getNetworkInterfaces(): Promise<LanInterface[]> {
  return invoke<LanInterface[]>("get_network_interfaces");
}

export async function openNetworkExtensionsSettings(): Promise<void> {
  return invoke<void>("open_network_extensions_settings");
}

export async function listIosSimulators(): Promise<IosSimulatorList> {
  return invoke<IosSimulatorList>("list_ios_simulators");
}

export async function installCertToIosSimulator(udid: string): Promise<void> {
  return invoke<void>("install_cert_to_ios_simulator", { udid });
}

export async function listAdbDevices(): Promise<AdbDeviceList> {
  return invoke<AdbDeviceList>("list_adb_devices");
}

export async function adbToggleReverse(
  serial: string,
  port: number,
  enable: boolean,
): Promise<AdbDeviceList> {
  return invoke<AdbDeviceList>("adb_toggle_reverse", { serial, port, enable });
}

export async function adbSetProxy(
  serial: string,
  proxyAddr: string | null,
): Promise<AdbDeviceList> {
  return invoke<AdbDeviceList>("adb_set_proxy", { serial, proxyAddr });
}

export async function exportAndroidSystemCert(
  hash: string,
  reveal = true,
): Promise<AndroidCertExportResult> {
  return invoke<AndroidCertExportResult>("export_android_system_cert", { hash, reveal });
}

export async function getPlatformInfo(): Promise<PlatformInfo> {
  return invoke<PlatformInfo>("get_platform_info");
}

export async function setWindowTheme(theme: "system" | "light" | "dark"): Promise<void> {
  return invoke<void>("set_window_theme", { theme });
}

export async function openDataDir(): Promise<void> {
  return invoke<void>("open_data_dir");
}

export async function saveFlowAttachment(args: {
  flowId: string;
  side: "request" | "response";
  attachmentId: string;
  filename?: string;
}): Promise<SavedAttachmentResult> {
  return invoke<SavedAttachmentResult>("save_flow_attachment", { args });
}

export async function revealExportedFile(path: string): Promise<void> {
  return invoke<void>("reveal_exported_file", { path });
}

export async function getAppSettings(): Promise<AppSettings> {
  return invoke<AppSettings>("get_app_settings");
}

export async function updateAppSettings(
  args: UpdateAppSettingsArgs,
): Promise<UpdateAppSettingsResult> {
  return invoke<UpdateAppSettingsResult>("update_app_settings", { args });
}

export async function syncTrayState(args: SyncTrayStateArgs): Promise<void> {
  if (!isTauriRuntime()) return;
  try {
    await invoke<void>("sync_tray_state", { args });
  } catch {
    // Tray may be unavailable on minimal Linux environments
  }
}

export async function toggleWindowMaximize(): Promise<void> {
  if (!isTauriRuntime()) return;
  await getCurrentWindow().toggleMaximize();
}
