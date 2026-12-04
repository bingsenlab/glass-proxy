use std::process::Command;

#[cfg(windows)]
use std::os::windows::io::AsRawHandle;

/// Cross-platform child process tree guard to prevent zombie sidecar processes.
pub struct ProcessGuard {
    #[cfg(unix)]
    pgid: i32,
    #[cfg(windows)]
    job_handle: isize,
}

#[cfg(unix)]
pub fn configure_command_for_isolation(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: setpgid(0, 0) is async-signal-safe and isolates the sidecar into its own process group.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[cfg(windows)]
pub fn configure_command_for_isolation(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(unix)]
impl ProcessGuard {
    pub fn attach(child: &std::process::Child) -> Self {
        Self {
            pgid: child.id() as i32,
        }
    }

    pub fn terminate_gracefully(&self) {
        if self.pgid > 0 {
            // Signal the entire process group
            unsafe {
                libc::kill(-self.pgid, libc::SIGTERM);
            }
        }
    }

    pub fn force_kill(&self) {
        if self.pgid > 0 {
            unsafe {
                libc::kill(-self.pgid, libc::SIGKILL);
            }
        }
    }
}

#[cfg(windows)]
impl ProcessGuard {
    pub fn attach(child: &std::process::Child) -> Self {
        use std::mem::size_of;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };

        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if !job.is_null() {
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const std::ffi::c_void,
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                let proc_handle = child.as_raw_handle();
                AssignProcessToJobObject(job, proc_handle);
            }
            Self {
                job_handle: job as isize,
            }
        }
    }

    pub fn terminate_gracefully(&self) {
        // Stdin shutdown command handles graceful exit on Windows.
    }

    pub fn force_kill(&self) {
        use windows_sys::Win32::System::JobObjects::TerminateJobObject;
        if self.job_handle != 0 {
            unsafe {
                TerminateJobObject(self.job_handle as *mut std::ffi::c_void, 1);
            }
        }
    }
}

#[cfg(windows)]
impl Drop for ProcessGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        if self.job_handle != 0 {
            unsafe {
                CloseHandle(self.job_handle as *mut std::ffi::c_void);
            }
            self.job_handle = 0;
        }
    }
}

/// Check if a process with the given PID appears to be alive on the current OS.
#[cfg(unix)]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let res = unsafe { libc::kill(pid as i32, 0) };
    if res == 0 {
        return true;
    }
    let err = std::io::Error::last_os_error().raw_os_error();
    err == Some(libc::EPERM)
}

#[cfg(windows)]
pub fn is_pid_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if pid == 0 {
        return false;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let mut exit_code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut exit_code);
        CloseHandle(handle);
        ok != 0 && exit_code == STILL_ACTIVE as u32
    }
}

const REDIRECTOR_EXE_SUFFIX: &str =
    "/Mitmproxy Redirector.app/Contents/MacOS/Mitmproxy Redirector";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanRedirector {
    pub pid: u32,
    pub lstart: String,
    pub owner_pid: u32,
    pub socket_path: String,
}

/// Parse a `Mitmproxy Redirector` command line strictly:
/// - The command itself must start with an absolute path ending in `REDIRECTOR_EXE_SUFFIX`
///   (rejecting wrapper commands like `sh -c ...`, `grep ...`, or `python3 ...`).
/// - The trailing arguments must include a standalone `/tmp/mitmproxy-<digits>` socket token.
fn parse_redirector_args(args: &str) -> Option<(u32, String)> {
    let trimmed = args.trim();
    let idx = trimmed.find(REDIRECTOR_EXE_SUFFIX)?;
    let prefix = &trimmed[..idx];
    // Prefix before `/Mitmproxy Redirector.app/...` must be empty (root) or an absolute path
    // with no shell wrapper arguments (e.g. `/Applications`, `/Users/foo/Applications`).
    if !prefix.is_empty()
        && (!prefix.starts_with('/')
            || prefix.contains(" -")
            || prefix.contains(" /")
            || prefix.contains('\'')
            || prefix.contains('"'))
    {
        return None;
    }

    let after_exe = &trimmed[idx + REDIRECTOR_EXE_SUFFIX.len()..];
    // Executable path must be immediately followed by whitespace and standalone arguments.
    if !after_exe.starts_with(char::is_whitespace) {
        return None;
    }

    for token in after_exe.split_whitespace() {
        if let Some(pid_part) = token.strip_prefix("/tmp/mitmproxy-") {
            if !pid_part.is_empty() && pid_part.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(owner_pid) = pid_part.parse::<u32>() {
                    return Some((owner_pid, token.to_string()));
                }
            }
        }
    }
    None
}

/// Parse `LC_ALL=C ps -eo pid=,lstart=,args=` lines into strictly matched orphan `Mitmproxy Redirector` entries.
pub fn find_orphan_redirectors<F>(ps_output: &str, is_owner_alive: F) -> Vec<OrphanRedirector>
where
    F: Fn(u32) -> bool,
{
    let mut orphans = Vec::new();
    for line in ps_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // `LC_ALL=C ps -o pid=,lstart=,args=` emits: `<pid> <Dow> <Mon> <Day> <HH:MM:SS> <Year> <args...>`
        let mut iter = trimmed.split_whitespace();
        let Some(pid_str) = iter.next() else {
            continue;
        };
        let Ok(helper_pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let mut lstart_parts = Vec::with_capacity(5);
        for _ in 0..5 {
            let Some(tok) = iter.next() else {
                break;
            };
            lstart_parts.push(tok);
        }
        if lstart_parts.len() != 5 {
            continue;
        }
        let lstart = lstart_parts.join(" ");

        // Locate the start of `<args...>` right after the 5th `lstart` token (the year).
        let Some(year_end) = find_nth_token_end(trimmed, 6) else {
            continue;
        };
        let args = trimmed[year_end..].trim_start();
        if let Some((owner_pid, socket_path)) = parse_redirector_args(args) {
            if !is_owner_alive(owner_pid) {
                orphans.push(OrphanRedirector {
                    pid: helper_pid,
                    lstart,
                    owner_pid,
                    socket_path,
                });
            }
        }
    }
    orphans
}

fn find_nth_token_end(s: &str, count: usize) -> Option<usize> {
    let mut in_token = false;
    let mut seen = 0usize;
    for (idx, ch) in s.char_indices() {
        if ch.is_whitespace() {
            if in_token {
                in_token = false;
                if seen == count {
                    return Some(idx);
                }
            }
        } else if !in_token {
            in_token = true;
            seen += 1;
        }
    }
    if in_token && seen == count {
        return Some(s.len());
    }
    None
}

/// Extract PIDs of orphan `Mitmproxy Redirector` helper processes from `pid=,args=` output
/// whose owner `glass_engine` PID is dead.
pub fn find_orphan_redirector_pids<F>(ps_output: &str, is_owner_alive: F) -> Vec<u32>
where
    F: Fn(u32) -> bool,
{
    let mut orphans = Vec::new();
    for line in ps_output.lines() {
        let trimmed = line.trim();
        let Some((pid_str, args)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(helper_pid) = pid_str.trim().parse::<u32>() else {
            continue;
        };
        if let Some((owner_pid, _)) = parse_redirector_args(args) {
            if !is_owner_alive(owner_pid) {
                orphans.push(helper_pid);
            }
        }
    }
    orphans
}

#[cfg(target_os = "macos")]
fn executable_matches_redirector(pid: u32) -> bool {
    extern "C" {
        fn proc_pidpath(pid: libc::c_int, buffer: *mut libc::c_void, buffersize: u32) -> libc::c_int;
    }
    let mut buf = [0u8; 4096];
    let ret = unsafe {
        proc_pidpath(
            pid as libc::c_int,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len() as u32,
        )
    };
    if ret <= 0 {
        return false;
    }
    let path = String::from_utf8_lossy(&buf[..ret as usize]);
    path.ends_with(REDIRECTOR_EXE_SUFFIX)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn executable_matches_redirector(_pid: u32) -> bool {
    true
}

#[cfg(unix)]
fn verify_orphan_redirector_identity(candidate: &OrphanRedirector) -> bool {
    if !executable_matches_redirector(candidate.pid) {
        return false;
    }
    let Ok(out) = Command::new("/bin/ps")
        .env("LC_ALL", "C")
        .args(["-p", &candidate.pid.to_string(), "-o", "pid=,lstart=,args="])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    find_orphan_redirectors(&text, is_pid_alive)
        .iter()
        .any(|live| live == candidate)
}

#[cfg(unix)]
fn remove_unix_socket_if_socket(path: &std::path::Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_socket() {
        return false;
    }
    std::fs::remove_file(path).is_ok()
}

#[cfg(unix)]
fn terminate_verified_orphans(candidates: Vec<OrphanRedirector>) {
    let mut signaled: Vec<OrphanRedirector> = Vec::new();
    for candidate in candidates {
        if verify_orphan_redirector_identity(&candidate) {
            unsafe {
                libc::kill(candidate.pid as i32, libc::SIGTERM);
            }
            signaled.push(candidate);
        }
    }

    if !signaled.is_empty() {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
        while std::time::Instant::now() < deadline {
            if signaled.iter().all(|c| !is_pid_alive(c.pid)) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        for candidate in &signaled {
            // Re-verify process identity (exe + lstart + standalone socket arg) before SIGKILL
            // so a reused PID or unrelated process can never be killed.
            if verify_orphan_redirector_identity(candidate) {
                unsafe {
                    libc::kill(candidate.pid as i32, libc::SIGKILL);
                }
            }
        }
    }
}

/// Clean up ONLY the orphan `Mitmproxy Redirector` helper and `/tmp/mitmproxy-<owner_pid>` Unix socket
/// belonging to a specific terminated sidecar PID. Safe for normal exits and in-process restarts.
#[cfg(unix)]
pub fn cleanup_mitmproxy_artifacts_for_owner(owner_pid: u32) {
    if is_pid_alive(owner_pid) {
        return;
    }
    if let Ok(out) = Command::new("/bin/ps")
        .env("LC_ALL", "C")
        .args(["-eo", "pid=,lstart=,args="])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            let candidates: Vec<OrphanRedirector> = find_orphan_redirectors(&text, is_pid_alive)
                .into_iter()
                .filter(|c| c.owner_pid == owner_pid)
                .collect();
            terminate_verified_orphans(candidates);
        }
    }
    let sock_path = std::path::PathBuf::from(format!("/tmp/mitmproxy-{owner_pid}"));
    let _ = remove_unix_socket_if_socket(&sock_path);
}

#[cfg(not(unix))]
pub fn cleanup_mitmproxy_artifacts_for_owner(_owner_pid: u32) {}

/// Clean up stale `/tmp/mitmproxy-<dead_pid>` Unix sockets and orphan `Mitmproxy Redirector` helpers
/// left behind by hard crashes (SIGKILL / power loss), strictly skipping live owner PIDs and non-sockets.
#[cfg(unix)]
pub fn cleanup_stale_mitmproxy_artifacts() {
    // 1. Identify and terminate orphan Mitmproxy Redirector helpers whose parent PID is dead,
    //    verifying executable path, standalone socket arg, and process start timestamp before each signal.
    if let Ok(out) = Command::new("/bin/ps")
        .env("LC_ALL", "C")
        .args(["-eo", "pid=,lstart=,args="])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            let candidates = find_orphan_redirectors(&text, is_pid_alive);
            terminate_verified_orphans(candidates);
        }
    }

    // 2. Remove stale /tmp/mitmproxy-<dead_pid> Unix domain socket files only (never regular files)
    if let Ok(entries) = std::fs::read_dir("/tmp") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let Some(pid_part) = name_str.strip_prefix("mitmproxy-") else {
                continue;
            };
            if !pid_part.is_empty() && pid_part.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(owner_pid) = pid_part.parse::<u32>() {
                    if !is_pid_alive(owner_pid) {
                        let _ = remove_unix_socket_if_socket(&entry.path());
                    }
                }
            }
        }
    }
}

#[cfg(not(unix))]
pub fn cleanup_stale_mitmproxy_artifacts() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_only_orphan_mitmproxy_redirectors() {
        let sample = "\
  51227 /Applications/Mitmproxy Redirector.app/Contents/MacOS/Mitmproxy Redirector /tmp/mitmproxy-51148
  62001 /Applications/Mitmproxy Redirector.app/Contents/MacOS/Mitmproxy Redirector /tmp/mitmproxy-61999
  63000 /bin/sh -c /Applications/Mitmproxy Redirector.app/Contents/MacOS/Mitmproxy Redirector /tmp/mitmproxy-51148
  64000 /usr/bin/grep Mitmproxy Redirector /tmp/mitmproxy-51148
  65000 /Applications/Mitmproxy Redirector.app/Contents/MacOS/Mitmproxy Redirector /tmp/mitmproxy-51148.bak
  70000 /usr/bin/python3 -m glass_engine
";
        let orphans = find_orphan_redirector_pids(sample, |owner_pid| owner_pid == 61999);
        assert_eq!(orphans, vec![51227]);
    }

    #[test]
    fn parses_lstart_and_rejects_wrappers_or_pid_reuse_mismatch() {
        let sample = "\
  51227 Thu Dec  3 11:00:01 2026 /Applications/Mitmproxy Redirector.app/Contents/MacOS/Mitmproxy Redirector /tmp/mitmproxy-51148
  51228 Thu Dec  3 11:00:02 2026 /bin/sh -c '/Applications/Mitmproxy Redirector.app/Contents/MacOS/Mitmproxy Redirector /tmp/mitmproxy-51148'
  51229 Thu Dec  3 11:00:03 2026 /Applications/Mitmproxy Redirector.app/Contents/MacOS/Mitmproxy Redirector /tmp/mitmproxy-61999
";
        let orphans = find_orphan_redirectors(sample, |owner_pid| owner_pid == 61999);
        assert_eq!(
            orphans,
            vec![OrphanRedirector {
                pid: 51227,
                lstart: "Thu Dec 3 11:00:01 2026".to_string(),
                owner_pid: 51148,
                socket_path: "/tmp/mitmproxy-51148".to_string(),
            }]
        );

        // Simulate PID reuse with a later start time
        let reused = "  51227 Thu Dec  3 11:00:09 2026 /Applications/Mitmproxy Redirector.app/Contents/MacOS/Mitmproxy Redirector /tmp/mitmproxy-51148\n";
        let after_reuse = find_orphan_redirectors(reused, |_| false);
        assert_ne!(after_reuse[0], orphans[0]);
    }

    #[cfg(unix)]
    #[test]
    fn socket_cleanup_removes_only_unix_sockets_never_regular_files() {
        use std::os::unix::net::UnixListener;

        let regular = std::path::PathBuf::from(format!(
            "/tmp/gp-test-regular-{}",
            std::process::id()
        ));
        let sock = std::path::PathBuf::from(format!(
            "/tmp/gp-test-sock-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&regular);
        let _ = std::fs::remove_file(&sock);

        std::fs::write(&regular, b"do not delete").expect("create regular file");
        let listener = UnixListener::bind(&sock).expect("bind unix socket");
        drop(listener);

        assert!(!remove_unix_socket_if_socket(&regular));
        assert!(regular.exists(), "regular file must never be deleted");

        assert!(remove_unix_socket_if_socket(&sock));
        assert!(!sock.exists(), "unix socket should be removed");

        let _ = std::fs::remove_file(&regular);
    }
}
