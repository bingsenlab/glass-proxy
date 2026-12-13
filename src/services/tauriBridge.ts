import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import type {
  AdbCertPushResult,
  AdbDeviceList,
  AndroidCertExportResult,
  AppSettings,
  AppVersionInfo,
  CaCertStatus,
  CliInstallStatus,
  EngineConnectionInfo,
  ExportCaBundleResult,
  ExportWireGuardKeysResult,
  ImportCaBundleResult,
  ImportWireGuardKeysResult,
  InstallCliResult,
  IosSimulatorList,
  LanInterface,
  McpHttpStatus,
  McpLanTokenView,
  PlatformInfo,
  RotateMcpLanTokenResponse,
  SavedAttachmentResult,
  SetWireGuardResult,
  SkillStatusSummary,
  SyncTrayStateArgs,
  SystemProxyStatus,
  UpdateAgentAccessArgs,
  UpdateAgentAccessResponse,
  UpdateAppSettingsArgs,
  UpdateAppSettingsResult,
  UpdateCheckResult,
  UpdateMcpLanConfigArgs,
  UpdateMcpLanConfigResponse,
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

export async function listAdbDevices(passive = false): Promise<AdbDeviceList> {
  return invoke<AdbDeviceList>("list_adb_devices", { passive });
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

export async function adbRestoreProxy(serial: string): Promise<AdbDeviceList> {
  return invoke<AdbDeviceList>("adb_restore_proxy", { serial });
}

export async function adbConnectUsbProxy(serial: string, port: number): Promise<AdbDeviceList> {
  return invoke<AdbDeviceList>("adb_connect_usb_proxy", { serial, port });
}

export async function adbDisconnectDevice(
  serial: string,
  port: number,
): Promise<AdbDeviceList> {
  return invoke<AdbDeviceList>("adb_disconnect_device", { serial, port });
}

export async function adbInstallCaCert(serial: string): Promise<AdbCertPushResult> {
  return invoke<AdbCertPushResult>("adb_install_ca_cert", { serial });
}

export async function exportAndroidSystemCert(
  hash: string,
  reveal = true,
): Promise<AndroidCertExportResult> {
  return invoke<AndroidCertExportResult>("export_android_system_cert", { hash, reveal });
}

export async function exportWireGuardKeys(
  locale?: string,
): Promise<ExportWireGuardKeysResult> {
  return invoke<ExportWireGuardKeysResult>("export_wireguard_keys", { locale });
}

export async function importWireGuardKeys(
  locale?: string,
): Promise<ImportWireGuardKeysResult> {
  return invoke<ImportWireGuardKeysResult>("import_wireguard_keys", { locale });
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

export async function updateAgentAccess(
  args: UpdateAgentAccessArgs,
): Promise<UpdateAgentAccessResponse> {
  return invoke<UpdateAgentAccessResponse>("update_agent_access", { args });
}

export async function rotateCliToken(): Promise<UpdateAgentAccessResponse> {
  return invoke<UpdateAgentAccessResponse>("rotate_cli_token");
}

export async function installCliToPath(): Promise<InstallCliResult> {
  return invoke<InstallCliResult>("install_cli_to_path");
}

export async function getMcpLanStatus(): Promise<McpHttpStatus> {
  return invoke<McpHttpStatus>("get_mcp_lan_status");
}

export async function getMcpLanToken(): Promise<McpLanTokenView> {
  return invoke<McpLanTokenView>("get_mcp_lan_token");
}

export async function updateMcpLanConfig(
  args: UpdateMcpLanConfigArgs,
): Promise<UpdateMcpLanConfigResponse> {
  return invoke<UpdateMcpLanConfigResponse>("update_mcp_lan_config", { args });
}

export async function rotateMcpLanToken(): Promise<RotateMcpLanTokenResponse> {
  return invoke<RotateMcpLanTokenResponse>("rotate_mcp_lan_token");
}

export async function disconnectMcpLanSession(sessionId: string): Promise<McpHttpStatus> {
  return invoke<McpHttpStatus>("disconnect_mcp_lan_session", { sessionId });
}

export async function getCliInstallStatus(): Promise<CliInstallStatus> {
  return invoke<CliInstallStatus>("get_cli_install_status");
}

export async function getSkillStatus(): Promise<SkillStatusSummary> {
  return invoke<SkillStatusSummary>("get_skill_status");
}

export async function installAgentSkill(
  target: string,
  force = false,
): Promise<Record<string, unknown>> {
  return invoke<Record<string, unknown>>("install_agent_skill", { target, force });
}

export async function updateAgentSkill(
  target?: string | null,
  force = false,
): Promise<Record<string, unknown>> {
  return invoke<Record<string, unknown>>("update_agent_skill", {
    target: target ?? null,
    force,
  });
}

export async function setWireGuardState(
  enabled: boolean,
  port?: number,
): Promise<SetWireGuardResult> {
  return invoke<SetWireGuardResult>("set_wireguard_state", { enabled, port });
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

export async function getAppVersion(): Promise<AppVersionInfo> {
  return invoke<AppVersionInfo>("get_app_version");
}

export async function checkForUpdate(): Promise<UpdateCheckResult> {
  return invoke<UpdateCheckResult>("check_for_update");
}

export async function downloadAndInstallUpdate(expectedVersion?: string | null): Promise<void> {
  return invoke<void>("download_and_install_update", {
    expectedVersion: expectedVersion ?? null,
  });
}

export async function openReleasePage(url?: string): Promise<void> {
  return invoke<void>("open_release_page", { url: url ?? null });
}
