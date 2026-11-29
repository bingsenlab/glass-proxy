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

/// Extract PIDs of orphan `Mitmproxy Redirector` helper processes whose owner `glass_engine` PID is dead.
pub fn find_orphan_redirector_pids<F>(ps_output: &str, is_owner_alive: F) -> Vec<u32>
where
    F: Fn(u32) -> bool,
{
    let mut orphans = Vec::new();
    for line in ps_output.lines() {
        let trimmed = line.trim();
        if !trimmed.contains("Mitmproxy Redirector") {
            continue;
        }
        let Some((pid_str, args)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(helper_pid) = pid_str.trim().parse::<u32>() else {
            continue;
        };
        if let Some(idx) = args.find("/tmp/mitmproxy-") {
            let after = &args[idx + "/tmp/mitmproxy-".len()..];
            let owner_digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(owner_pid) = owner_digits.parse::<u32>() {
                if !is_owner_alive(owner_pid) {
                    orphans.push(helper_pid);
                }
            }
        }
    }
    orphans
}

/// Clean up stale `/tmp/mitmproxy-<dead_pid>` sockets and orphan `Mitmproxy Redirector` helpers
/// left behind by hard crashes (SIGKILL / power loss), strictly skipping live owner PIDs.
#[cfg(unix)]
pub fn cleanup_stale_mitmproxy_artifacts() {
    // 1. Terminate any orphan Mitmproxy Redirector whose parent mitmproxy PID is already dead
    if let Ok(out) = Command::new("/bin/ps").args(["-eo", "pid=,args="]).output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for helper_pid in find_orphan_redirector_pids(&text, is_pid_alive) {
                unsafe {
                    libc::kill(helper_pid as i32, libc::SIGTERM);
                }
            }
        }
    }

    // 2. Remove stale /tmp/mitmproxy-<dead_pid> unix domain socket files
    if let Ok(entries) = std::fs::read_dir("/tmp") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let Some(pid_part) = name_str.strip_prefix("mitmproxy-") else {
                continue;
            };
            if let Ok(owner_pid) = pid_part.parse::<u32>() {
                if !is_pid_alive(owner_pid) {
                    let _ = std::fs::remove_file(entry.path());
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
  70000 /usr/bin/python3 -m glass_engine
";
        let orphans = find_orphan_redirector_pids(sample, |owner_pid| owner_pid == 61999);
        assert_eq!(orphans, vec![51227]);
    }
}
