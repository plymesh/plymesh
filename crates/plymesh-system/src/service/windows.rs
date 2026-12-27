//! As LocalSystem if the service needs all privileges, otherwise as LocalService.

use std::ffi::{OsStr, OsString};
use std::sync::{Arc, Mutex, OnceLock};

use tokio::sync::mpsc;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{Error, define_windows_service, service_dispatcher};

use super::*;
use crate::firewall::{self, tool};

/// The one that this process is.
static THIS: OnceLock<&'static Service> = OnceLock::new();

/// Who can control the service, for the next version.
const USERS: &str = "users.txt";
/// Error codes of Windows.
const ACCESS_DENIED: i32 = 5;
const DOES_NOT_EXIST: i32 = 1060;

/// Everything is in there, because only administrators can write there.
fn home(service: &Service) -> io::Result<PathBuf> {
    let programs = std::env::var_os("ProgramFiles").ok_or(io::ErrorKind::NotFound)?;
    Ok(PathBuf::from(programs).join(service.title))
}

pub fn directory(service: &Service) -> io::Result<PathBuf> {
    Ok(home(service)?.join("data"))
}

pub fn log(service: &Service) -> String {
    let file = service.log_file().ok().flatten().unwrap_or_default();
    file.display().to_string()
}

fn error(e: Error) -> io::Error {
    match e {
        Error::Winapi(e) if e.raw_os_error() == Some(ACCESS_DENIED) => {
            io::Error::new(io::ErrorKind::PermissionDenied, "this has to be run as administrator")
        }
        Error::Winapi(e) if e.raw_os_error() == Some(DOES_NOT_EXIST) => {
            io::Error::new(io::ErrorKind::NotFound, "the service is not installed")
        }
        Error::Winapi(e) => e,
        e => io::Error::other(e),
    }
}

type Installed = windows_service::service::Service;

fn open(service: &Service, access: ServiceAccess) -> io::Result<Installed> {
    let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT);
    manager.and_then(|m| m.open_service(service.name, access)).map_err(error)
}

fn stop(service: &Installed) -> io::Result<()> {
    let is_stopped =
        || service.query_status().is_ok_and(|s| s.current_state == ServiceState::Stopped);
    if is_stopped() {
        return Ok(());
    }
    // It may be stopping already.
    let _ = service.stop();
    if wait_until(is_stopped) {
        return Ok(());
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "the service does not stop"))
}

/// Only the system, administrators, the service and `readers` have access.
fn protect(service: &Service, directory: &Path, readers: &[String]) -> io::Result<()> {
    let path = directory.to_string_lossy();
    // By their numbers, because the names depend on the language.
    let mut args = vec![&*path, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F"];
    args.push("*S-1-5-32-544:(OI)(CI)F");
    if !service.is_privileged {
        args.push("*S-1-5-19:(OI)(CI)F");
    }
    let readers: Vec<_> = readers.iter().map(|u| format!("{u}:(OI)(CI)RX")).collect();
    args.extend(readers.iter().map(String::as_str));
    call(&tool("icacls.exe"), &args).map(|_| ())
}

/// The one who works with this computer. Whoever has agreed to run this as an administrator may
/// be somebody else.
fn user() -> Option<String> {
    use windows_sys::Win32::System::RemoteDesktop::{
        WTS_CURRENT_SESSION, WTSDomainName, WTSFreeMemory, WTSQuerySessionInformationW, WTSUserName,
    };

    let ask = |what| {
        let (mut text, mut size) = (std::ptr::null_mut(), 0);
        // SAFETY: The pointers belong to variables that live until this returns. The first
        // argument means this computer.
        let is_ok = unsafe {
            WTSQuerySessionInformationW(
                std::ptr::null_mut(),
                WTS_CURRENT_SESSION,
                what,
                &mut text,
                &mut size,
            )
        };
        if is_ok == 0 || text.is_null() {
            return None;
        }
        // SAFETY: It has returned that many bytes there, which stay until they are freed.
        let units = unsafe { std::slice::from_raw_parts(text, size as usize / 2) };
        let name = String::from_utf16_lossy(units.split(|u| *u == 0).next().unwrap_or_default());
        // SAFETY: It is from above, and nothing uses it any more.
        unsafe { WTSFreeMemory(text.cast()) };
        Some(name).filter(|n| !n.is_empty())
    };
    // There is nobody if this comes from the network.
    let session = ask(WTSDomainName).zip(ask(WTSUserName));
    let this = || std::env::var("USERDOMAIN").ok().zip(std::env::var("USERNAME").ok());
    session.or_else(this).map(|(domain, name)| format!("{domain}\\{name}"))
}

/// Adds a directory to where the system looks for programs, or removes it.
fn change_path(directory: &Path, is_there: bool) {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_EXPAND_SZ, REG_SZ};

    const KEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
    let change = || -> io::Result<()> {
        let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
        let key = machine.open_subkey_with_flags(KEY, KEY_READ | KEY_WRITE)?;
        let mut value = key.get_raw_value("Path")?;
        if value.vtype != REG_EXPAND_SZ && value.vtype != REG_SZ {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let units: Vec<_> =
            value.bytes.as_chunks().0.iter().map(|b| u16::from_le_bytes(*b)).collect();
        // Nothing else in there may get lost.
        let old = String::from_utf16(&units).map_err(io::Error::other)?;
        let old = old.trim_end_matches('\0');
        let Some(new) = with_directory(old, &directory.to_string_lossy(), is_there) else {
            return Ok(());
        };
        value.bytes = new.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
        key.set_raw_value("Path", &value)?;
        tell_about_path();
        Ok(())
    };
    // The program also works without it.
    if let Err(error) = change() {
        eprintln!("note: {} is not in PATH: {error}", directory.display());
    }
}

/// Nothing if it does not change.
fn with_directory(path: &str, directory: &str, is_there: bool) -> Option<String> {
    let is_it = |p: &&str| p.trim_end_matches('\\').eq_ignore_ascii_case(directory);
    match (path.split(';').any(|p| is_it(&p)), is_there) {
        (false, true) => Some(format!(
            "{}{directory}",
            match path {
                "" => String::new(),
                _ => format!("{};", path.trim_end_matches(';')),
            }
        )),
        (true, false) => Some(path.split(';').filter(|p| !is_it(p)).collect::<Vec<_>>().join(";")),
        _ => None,
    }
}

/// New terminals use it then, without a restart.
fn tell_about_path() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
    };

    let what: Vec<u16> = "Environment\0".encode_utf16().collect();
    // SAFETY: The text ends with zero and lives until this returns, and there is no result.
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            what.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            1000,
            std::ptr::null_mut(),
        )
    };
}

pub fn install(service: &Service, users: &[String]) -> io::Result<()> {
    let access = ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE;
    let manager = ServiceManager::local_computer(None::<&OsStr>, access).map_err(error)?;
    let program = std::env::current_exe()?;
    if let Some(missing) = service.libraries.iter().find(|l| !program.with_file_name(l).exists()) {
        let text = format!("{missing} has to be in the directory of this program");
        return Err(io::Error::new(io::ErrorKind::NotFound, text));
    }

    let all = ServiceAccess::QUERY_STATUS
        | ServiceAccess::START
        | ServiceAccess::STOP
        | ServiceAccess::CHANGE_CONFIG;
    let old = manager.open_service(service.name, all).ok();
    old.as_ref().map_or(Ok(()), stop)?;

    let (home, data) = (home(service)?, directory(service)?);
    let list = home.join(USERS);
    let users = match (users, &old) {
        ([], Some(_)) => fs::read_to_string(&list).ok(),
        _ => None,
    }
    .map(|text| text.lines().map(str::to_owned).collect::<Vec<_>>())
    .filter(|users| !users.is_empty())
    .unwrap_or_else(|| {
        if users.is_empty() { user().into_iter().collect() } else { users.to_vec() }
    });
    let entry = (service.entry)().ok_or(io::ErrorKind::NotFound)?;
    if entry.exists() {
        // Other users may have had access.
        fs::remove_dir_all(&entry)?;
    }
    for (directory, readers) in [(&data, &[][..]), (&entry, &users)] {
        fs::create_dir_all(directory)?;
        protect(service, directory, readers)?;
    }
    let target = home.join(service.name).with_extension("exe");
    copy(&program, &target)?;
    for library in service.libraries {
        copy(&program.with_file_name(library), &home.join(library))?;
    }
    fs::write(&list, users.join("\n"))?;
    change_path(&home, true);

    let info = ServiceInfo {
        name: service.name.into(),
        display_name: service.title.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: target.clone(),
        launch_arguments: vec!["service".into(), "run".into()],
        dependencies: Vec::new(),
        account_name: (!service.is_privileged).then(|| r"NT AUTHORITY\LocalService".into()),
        account_password: None,
    };
    let installed = match old {
        Some(installed) => installed.change_config(&info).map(|()| installed),
        None => manager.create_service(&info, all),
    };
    let installed = installed.map_err(error)?;
    installed.set_description(service.description).map_err(error)?;
    let again = |secs| ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: Duration::from_secs(secs),
    };
    let actions = ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(3600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![again(2), again(10), again(60)]),
    };
    installed.update_failure_actions(actions).map_err(error)?;
    // Also if it ends by itself with an error.
    installed.set_failure_actions_on_non_crash_failures(true).map_err(error)?;
    // Other nodes may try to connect first.
    firewall::allow_program(service.title, &target);
    installed.start::<&OsStr>(&[]).map_err(error)
}

pub fn uninstall(service: &Service) -> io::Result<()> {
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE;
    let installed = open(service, access)?;
    stop(&installed)?;
    firewall::forbid(service.title);
    let home = home(service)?;
    let _ = fs::remove_file(home.join(USERS));
    change_path(&home, false);
    installed.delete().map_err(error)
}

pub fn run(service: &'static Service, _: Vec<u32>) -> io::Result<()> {
    let this = THIS.get_or_init(|| service);
    service_dispatcher::start(this.name, service_main).map_err(error)
}

define_windows_service!(service_main, handle);

fn handle(_: Vec<OsString>) {
    let Some(service) = THIS.get() else { return };
    let (sender, mut stopped) = mpsc::unbounded_channel();
    let handler = move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = sender.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    // Without it, the system ends this process.
    let Ok(handle) = service_control_handler::register(service.name, handler) else { return };
    let handle = Arc::new(Mutex::new(handle));
    let report = move |state, exit_code| {
        let status = ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: match state {
                ServiceState::Running => {
                    ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
                }
                _ => ServiceControlAccept::empty(),
            },
            exit_code,
            checkpoint: 0,
            wait_hint: PATIENCE,
            process_id: None,
        };
        let _ = crate::lock(&handle).set_service_status(status);
    };
    let good = ServiceExitCode::Win32(0);
    report(ServiceState::Running, good);
    let r = report.clone();
    let stopped = async move {
        stopped.recv().await;
        r(ServiceState::StopPending, good);
    };
    let result = tokio::runtime::Runtime::new()
        .and_then(|runtime| runtime.block_on((service.serve)(Vec::new(), Box::pin(stopped))));
    let code = if result.is_ok() { good } else { ServiceExitCode::ServiceSpecific(1) };
    report(ServiceState::Stopped, code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_else_in_the_path_changes() {
        let (home, path) = (r"C:\Program Files\Plymesh", r"%SystemRoot%\system32;;C:\a b\;C:\x");
        let new = with_directory(path, home, true).unwrap();
        assert_eq!(new, format!("{path};{home}"));
        assert_eq!(with_directory(&new, home, true), None);
        assert_eq!(with_directory(&new.to_lowercase(), home, true), None);
        assert_eq!(with_directory(&new, home, false).unwrap(), path);
        assert_eq!(with_directory(path, home, false), None);
        assert_eq!(with_directory("", home, true).unwrap(), home);
        assert_eq!(with_directory(r"C:\a;", home, true).unwrap(), format!(r"C:\a;{home}"));
    }

    #[test]
    fn somebody_uses_this_computer() {
        assert!(user().is_some_and(|u| u.len() > 2 && u.contains('\\')));
    }
}
