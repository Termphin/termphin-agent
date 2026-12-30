use std::collections::{HashMap, HashSet};
use std::env;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirEntryExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::{
    CLIENT_WRITE_TIMEOUT, CONTROL_JOIN, CONTROL_TAKE, CWD_POLL_INTERVAL, ClientQueue, DetachKey,
    Ending, FRAME_ATTACH, FRAME_CONTROL, FRAME_CONTROL_STATE, FRAME_DEVICE, FRAME_DEVICE_CONTROL,
    FRAME_ERROR, FRAME_EXIT, FRAME_HISTORY, FRAME_INPUT, FRAME_KILL, FRAME_OK, FRAME_OUTPUT,
    FRAME_PRESENCE, FRAME_RENAME, FRAME_REPLAY_DONE, FRAME_RESIZE, FRAME_RESUME, FRAME_RESUME_DONE,
    FRAME_STATUS, FRAME_STATUS_RESPONSE, HANDSHAKE_TIMEOUT, History, MAX_CLIENTS, OutputPosition,
    PRESENCE_BACK_MARKER, PresenceEvent, PresenceKeys, REPLAY_CHUNK_SIZE, REPLAY_END_MARKER,
    RESUME_END_MARKER, RestoreState, SCROLLBACK_FLUSH_EVERY_TICKS, SESSION_ENV, TermSize, Typed,
    Viewers, control_marker, decode_size, devices_field, encode_control_state, encode_size,
    invalid_input, offset_marker, read_frame, send_frame, validate_name,
};

static RESIZE_PENDING: AtomicBool = AtomicBool::new(false);

fn to_winsize(size: TermSize) -> libc::winsize {
    libc::winsize {
        ws_row: size.rows,
        ws_col: size.cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}

fn from_winsize(size: libc::winsize) -> TermSize {
    TermSize {
        cols: size.ws_col,
        rows: size.ws_row,
    }
}

fn base_dir() -> io::Result<PathBuf> {
    let home = env::var_os("HOME").ok_or_else(|| invalid_input("HOME is not set"))?;
    Ok(PathBuf::from(home)
        .join(".cache")
        .join("termphin")
        .join("sessions"))
}

fn session_dir(name: &str) -> io::Result<PathBuf> {
    validate_name(name)?;
    Ok(base_dir()?.join(name))
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn termphin_agent_shell_cwd(
        pid: libc::pid_t,
        out: *mut libc::c_char,
        out_len: libc::c_int,
    ) -> libc::c_int;
}

#[cfg(not(target_os = "macos"))]
fn current_boot_id() -> Option<String> {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_owned())
}

#[cfg(target_os = "macos")]
fn current_boot_id() -> Option<String> {
    let mut mib = [libc::CTL_KERN, libc::KERN_BOOTTIME];
    let mut boottime: libc::timeval = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of::<libc::timeval>();
    let result = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            (&raw mut boottime).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    (result == 0).then(|| boottime.tv_sec.to_string())
}

/// Whether the program holding the session's terminal reads keys one by
/// one - canonical mode off, as an interactive program such as an AI agent
/// sets it - rather than lines, which is what tells one waiting for its user
/// from a log that just went still. The master end reports the terminal's
/// settings on Linux and macOS alike.
fn terminal_waits_for_keys(state: &MasterState) -> bool {
    let fd = state.pty.lock().expect("pty mutex poisoned").as_raw_fd();
    let mut settings = unsafe { std::mem::zeroed::<libc::termios>() };
    (unsafe { libc::tcgetattr(fd, &mut settings) } == 0) && settings.c_lflag & libc::ICANON == 0
}

/// How a notification names the command leading process group [group]:
/// its command line through [`crate::relay::command_label`] where the system
/// shows it (`/proc/<pid>/cmdline` on Linux), else `/proc/<pid>/comm`. macOS
/// has neither, and the notification then just says a command finished.
#[cfg(not(target_os = "macos"))]
fn command_name(group: i32) -> Option<String> {
    crate::relay::command_label(&process_argv(group)).or_else(|| {
        let name = fs::read_to_string(format!("/proc/{group}/comm")).ok()?;
        let name = name.trim();
        (!name.is_empty()).then(|| name.to_owned())
    })
}

/// The arguments process [pid] was started with; empty when they cannot be
/// read.
#[cfg(not(target_os = "macos"))]
fn process_argv(pid: i32) -> Vec<String> {
    fs::read(format!("/proc/{pid}/cmdline"))
        .unwrap_or_default()
        .split(|&byte| byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect()
}

/// How a notification names the command leading process group [group]:
/// its arguments, as `sysctl(KERN_PROCARGS2)` reports them, through
/// [`crate::relay::command_label`].
#[cfg(target_os = "macos")]
fn command_name(group: i32) -> Option<String> {
    crate::relay::command_label(&process_argv(group))
}

#[cfg(target_os = "macos")]
fn process_argv(pid: i32) -> Vec<String> {
    process_arguments(pid).unwrap_or_default()
}

#[cfg(target_os = "macos")]
fn process_arguments(pid: i32) -> Option<Vec<String>> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut size: libc::size_t = 0;
    let probed = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if probed != 0 || size == 0 {
        return None;
    }
    let mut buffer = vec![0_u8; size];
    let read = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            buffer.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if read != 0 {
        return None;
    }
    buffer.truncate(size);
    procargs_argv(&buffer)
}

/// How long tmux gets to answer [`tmux_command`]; it takes milliseconds.
const TMUX_PATIENCE: Duration = Duration::from_millis(500);

/// The command in the pane that process group [group] shows, when it is a
/// tmux client: tmux has the terminal then, and whoever is typed at is the
/// program in its active pane. Empty for a pane at its shell. `None` when it
/// is not tmux, or tmux does not say.
fn tmux_command(group: i32) -> Option<String> {
    let argv = process_argv(group);
    let server = tmux_server(&argv)?;
    let mut command = std::process::Command::new(process_file(group, &argv[0]));
    command
        .args(server)
        .args(["list-clients", "-F", "#{client_pid} #{pane_pid}"]);
    if let Some(directory) = process_variable(group, "TMUX_TMPDIR") {
        command.env("TMUX_TMPDIR", directory);
    }
    let shown = answer_within(&mut command, TMUX_PATIENCE)?;
    let pane = tmux_pane(&shown, group)?;
    let front = foreground_group(pane)?;
    if front == pane && command_name(front).as_deref().is_none_or(is_login_shell) {
        return Some(String::new());
    }
    command_name(front)
}

fn is_login_shell(name: &str) -> bool {
    crate::is_shell(name.trim_start_matches('-'))
}

/// The options that say which server the tmux client started with [argv]
/// talks to, or `None` when [argv] is not tmux.
fn tmux_server(argv: &[String]) -> Option<Vec<String>> {
    let (program, arguments) = argv.split_first()?;
    if program.rsplit('/').next() != Some("tmux") {
        return None;
    }
    let mut server = Vec::new();
    let mut arguments = arguments.iter();
    while let Some(argument) = arguments.next() {
        let Some(flags) = argument.strip_prefix('-') else {
            break;
        };
        let Some(at) = flags.find(['L', 'S', 'c', 'f', 'T']) else {
            continue;
        };
        let (option, value) = flags[at..].split_at(1);
        let value = if value.is_empty() {
            arguments.next()?.clone()
        } else {
            value.to_owned()
        };
        if matches!(option, "L" | "S") {
            server.extend([format!("-{option}"), value]);
        }
    }
    Some(server)
}

/// The pane client [client] shows, out of tmux's `client_pid pane_pid`
/// lines.
fn tmux_pane(clients: &str, client: i32) -> Option<i32> {
    clients.lines().find_map(|line| {
        let (pid, pane) = line.split_once(' ')?;
        (pid.parse() == Ok(client)).then(|| pane.trim().parse().ok())?
    })
}

/// The file process [pid] runs where the system shows it, else [name] as it
/// was started, to be found on the path.
fn process_file(pid: i32, name: &str) -> PathBuf {
    fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .filter(|file| file.exists())
        .unwrap_or_else(|| PathBuf::from(name))
}

/// An environment variable process [pid] started with, on Linux.
fn process_variable(pid: i32, name: &str) -> Option<String> {
    let environment = fs::read(format!("/proc/{pid}/environ")).ok()?;
    environment.split(|&byte| byte == 0).find_map(|entry| {
        let entry = std::str::from_utf8(entry).ok()?;
        entry
            .strip_prefix(name)?
            .strip_prefix('=')
            .map(str::to_owned)
    })
}

/// The process group in front on the terminal process [pid] is on.
fn foreground_group(pid: i32) -> Option<i32> {
    let group = if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
        let after = &stat[stat.rfind(')')? + 1..];
        after.split_whitespace().nth(5)?.parse().ok()?
    } else {
        let output = std::process::Command::new("ps")
            .args(["-o", "tpgid=", "-p", &pid.to_string()])
            .output()
            .ok()?;
        String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse()
            .ok()?
    };
    (group > 0).then_some(group)
}

/// What [command] prints, or `None` when it fails or takes longer than
/// [patience]: it is ended then, as a server that hangs must not take the
/// session with it.
fn answer_within(command: &mut std::process::Command, patience: Duration) -> Option<String> {
    let mut child = command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let until = std::time::Instant::now() + patience;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(2));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let mut text = String::new();
    child.stdout.take()?.read_to_string(&mut text).ok()?;
    status.success().then_some(text)
}

/// The arguments in a `KERN_PROCARGS2` buffer: the argument count as a
/// native `int`, the executable's path, NUL padding, then the arguments,
/// each ending in a NUL, with the environment after them.
#[cfg(any(test, target_os = "macos"))]
fn procargs_argv(buffer: &[u8]) -> Option<Vec<String>> {
    let count = usize::try_from(i32::from_ne_bytes(buffer.get(..4)?.try_into().ok()?)).ok()?;
    let rest = buffer.get(4..)?;
    let path_end = rest.iter().position(|&byte| byte == 0)?;
    let rest = &rest[path_end..];
    let start = rest.iter().position(|&byte| byte != 0)?;
    let argv = rest[start..]
        .split(|&byte| byte == 0)
        .take(count)
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect::<Vec<_>>();
    (argv.len() == count && count > 0).then_some(argv)
}

#[cfg(not(target_os = "macos"))]
fn shell_cwd(pid: libc::pid_t) -> Option<PathBuf> {
    fs::read_link(format!("/proc/{pid}/cwd")).ok()
}

#[cfg(target_os = "macos")]
fn shell_cwd(pid: libc::pid_t) -> Option<PathBuf> {
    let mut buf = [0_u8; 1024];
    let n =
        unsafe { termphin_agent_shell_cwd(pid, buf.as_mut_ptr().cast(), buf.len() as libc::c_int) };
    (n > 0).then(|| PathBuf::from(std::ffi::OsStr::from_bytes(&buf[..n as usize])))
}

fn socket_path(name: &str) -> io::Result<PathBuf> {
    Ok(session_dir(name)?.join("control.sock"))
}

fn prepare_base_dir() -> io::Result<PathBuf> {
    let base = base_dir()?;
    fs::create_dir_all(&base)?;
    let metadata = fs::symlink_metadata(&base)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(io::Error::other("session base path is not a directory"));
    }
    fs::set_permissions(&base, fs::Permissions::from_mode(0o700))?;
    Ok(base)
}

struct CreationLock {
    file: File,
}

impl CreationLock {
    fn acquire() -> io::Result<Self> {
        let base = prepare_base_dir()?;
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(base.join(".lock"))?;
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { file })
    }
}

impl Drop for CreationLock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub(crate) fn attach_command(
    name: &str,
    replay: bool,
    resume: Option<String>,
    control: bool,
    device: Option<&str>,
    stdio: Option<TermSize>,
) -> io::Result<()> {
    let resume = resume
        .map(|value| {
            OutputPosition::parse(&value)
                .ok_or_else(|| invalid_input("invalid resume position, expected <epoch>:<offset>"))
        })
        .transpose()?;
    install_attach_signal_handlers()?;
    // With `--stdio` the app's pipes stand in for a terminal: there is none
    // to put in raw mode, and its size comes from the app.
    let _raw_mode = match stdio {
        None => Some(RawModeGuard::enable(libc::STDIN_FILENO)?),
        Some(_) => None,
    };
    let attach = |replay, resume| try_attach(name, replay, resume, false, control, device, stdio);

    if !replay {
        attach(false, resume)?;
        return Ok(());
    }
    if attach(true, resume)? == Attachment::ReplayRejected {
        // Masters started by an older build refuse a history larger than one
        // frame. Reaching a session without its scrollback beats refusing to
        // reach it at all, so drop the replay and attach again.
        attach(false, None)?;
    }
    Ok(())
}

/// Modes a program in the session may have left the person's own terminal
/// in: the alternate screen, a hidden cursor, mouse reporting, bracketed
/// paste, the application keypad, colours.
const RESET_ON_DETACH: &[u8] =
    b"\x1b[?1049l\x1b[?25h\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?2004l\x1b>\x1b[0m\r\n";

pub(crate) fn attach_person(name: &str) -> io::Result<Ending> {
    install_attach_signal_handlers()?;
    let attachment = {
        let _raw_mode = RawModeGuard::enable(libc::STDIN_FILENO)?;
        match try_attach(name, true, None, true, false, None, None)? {
            Attachment::ReplayRejected => try_attach(name, false, None, true, false, None, None)?,
            other => other,
        }
    };
    let mut output = io::stdout().lock();
    output.write_all(RESET_ON_DETACH)?;
    output.flush()?;
    Ok(match attachment {
        Attachment::Detached => Ending::Detached,
        _ => Ending::Ended,
    })
}

fn try_attach(
    name: &str,
    replay: bool,
    resume: Option<OutputPosition>,
    detach_key: bool,
    control: bool,
    device: Option<&str>,
    stdio: Option<TermSize>,
) -> io::Result<Attachment> {
    let size = stdio.map_or_else(|| terminal_size(libc::STDIN_FILENO), to_winsize);
    let mut stream = connect_or_create(name, size)?;
    let directory = fs::metadata(base_dir()?.join(name))
        .ok()
        .map(|found| found.ino());
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    // Masters that predate an optional frame return an error for it, then
    // still accept FRAME_ATTACH. The client ignores one such compatibility
    // error per optional frame below.
    let mut optional_frames = 0;
    if replay {
        send_frame(&mut stream, FRAME_HISTORY, &[])?;
        optional_frames += 1;
    }
    if let Some(position) = resume {
        send_frame(&mut stream, FRAME_RESUME, &position.encode())?;
        optional_frames += 1;
    }
    if control {
        send_frame(&mut stream, FRAME_CONTROL, &[CONTROL_JOIN])?;
        optional_frames += 1;
    }
    send_frame(&mut stream, FRAME_ATTACH, &encode_size(from_winsize(size)))?;
    if let Some(device) = device {
        send_frame(&mut stream, FRAME_DEVICE, device.as_bytes())?;
        optional_frames += 1;
    }
    bridge_terminal(
        directory,
        stream,
        replay,
        optional_frames,
        detach_key.then(DetachKey::default),
    )
}

#[derive(PartialEq, Eq)]
enum Attachment {
    /// The session ended, or input closed.
    Finished,
    /// The person pressed the detach key.
    Detached,
    /// The master refused the attach while replaying, before any output
    /// reached the terminal, so retrying without a replay is still safe.
    ReplayRejected,
}

/// What trying a session's control socket said about its master. Only
/// [`Probe::Absent`] means the directory is leftovers - reading a connection
/// that merely failed as absence would delete a live session and start a
/// second master on its name.
enum Probe {
    Listening(UnixStream),
    Absent,
    Unknown(io::Error),
}

fn probe_socket(path: &Path) -> Probe {
    match UnixStream::connect(path) {
        Ok(stream) => Probe::Listening(stream),
        Err(error) => match error.kind() {
            io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound => Probe::Absent,
            _ => Probe::Unknown(error),
        },
    }
}

fn connect_or_create(name: &str, size: libc::winsize) -> io::Result<UnixStream> {
    match probe_socket(&socket_path(name)?) {
        Probe::Listening(stream) => return Ok(stream),
        Probe::Unknown(error) => return Err(error),
        Probe::Absent => {}
    }

    let lock = CreationLock::acquire()?;
    match probe_socket(&socket_path(name)?) {
        Probe::Listening(stream) => return Ok(stream),
        Probe::Unknown(error) => return Err(error),
        Probe::Absent => {}
    }

    let directory = session_dir(name)?;
    let restore = if directory.exists() {
        let restore = RestoreState::load(&directory, current_boot_id().as_deref());
        fs::remove_dir_all(&directory)?;
        restore
    } else {
        RestoreState::default()
    };
    fs::create_dir(&directory)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;

    if let Err(error) = spawn_master(name, size, restore) {
        let _ = fs::remove_dir_all(&directory);
        return Err(error);
    }
    drop(lock);

    for _ in 0..40 {
        match UnixStream::connect(socket_path(name)?) {
            Ok(stream) => return Ok(stream),
            Err(_) => thread::sleep(Duration::from_millis(25)),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "session master did not start",
    ))
}

#[cfg(not(target_os = "macos"))]
fn cloexec_pipe() -> io::Result<[RawFd; 2]> {
    let mut pipe_fds = [0; 2];
    if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pipe_fds)
}

#[cfg(target_os = "macos")]
fn cloexec_pipe() -> io::Result<[RawFd; 2]> {
    let mut pipe_fds = [0; 2];
    if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    for fd in pipe_fds {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(pipe_fds)
}

#[cfg(target_os = "macos")]
unsafe fn call_openpty(
    master_fd: &mut libc::c_int,
    slave_fd: &mut libc::c_int,
    size: &libc::winsize,
) -> libc::c_int {
    let mut size = *size;
    unsafe {
        libc::openpty(
            master_fd,
            slave_fd,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut size,
        )
    }
}

#[cfg(not(target_os = "macos"))]
unsafe fn call_openpty(
    master_fd: &mut libc::c_int,
    slave_fd: &mut libc::c_int,
    size: &libc::winsize,
) -> libc::c_int {
    unsafe {
        libc::openpty(
            master_fd,
            slave_fd,
            std::ptr::null_mut(),
            std::ptr::null(),
            size,
        )
    }
}

fn spawn_master(name: &str, size: libc::winsize, restore: RestoreState) -> io::Result<()> {
    let pipe_fds = cloexec_pipe()?;

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        close_fd(pipe_fds[0]);
        close_fd(pipe_fds[1]);
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        close_fd(pipe_fds[0]);
        master_process(name.to_owned(), size, pipe_fds[1], restore);
    }

    close_fd(pipe_fds[1]);
    let ready = read_ready_within(pipe_fds[0], MASTER_READY_TIMEOUT_MS);
    close_fd(pipe_fds[0]);
    if ready {
        Ok(())
    } else {
        Err(io::Error::other("session master failed to initialize"))
    }
}

const MASTER_READY_TIMEOUT_MS: libc::c_int = 10_000;

/// Reads the one readiness byte. Finite on purpose: the caller is an SSH
/// command with a user waiting, so a master stuck before it could answer has
/// to fail the attach rather than hang it.
fn read_ready_within(fd: RawFd, timeout_ms: libc::c_int) -> bool {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
    loop {
        let remaining = match deadline.checked_duration_since(Instant::now()) {
            Some(remaining) => remaining.as_millis() as libc::c_int,
            None => return false,
        };
        let mut poll_fd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        match unsafe { libc::poll(&mut poll_fd, 1, remaining) } {
            0 => return false,
            count if count < 0 => {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return false;
            }
            _ => {}
        }
        let mut ready = [0_u8; 1];
        let read = unsafe { libc::read(fd, ready.as_mut_ptr().cast(), 1) };
        if read < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return read == 1 && ready[0] == 1;
    }
}

fn master_process(name: String, size: libc::winsize, ready_fd: RawFd, restore: RestoreState) -> ! {
    let setup = (|| -> io::Result<(UnixListener, File, Arc<MasterState>)> {
        if unsafe { libc::setsid() } < 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        }
        install_master_sigterm_handler()?;
        redirect_stdio()?;
        // Still single-threaded: nothing else can be reading the environment.
        unsafe { env::set_var(SESSION_ENV, &name) };

        let directory = session_dir(&name)?;
        unsafe { env::set_var(crate::SESSION_ID_ENV, crate::session_id(&directory)) };
        let path = directory.join("control.sock");
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;

        let mut master_fd = -1;
        let mut slave_fd = -1;
        if unsafe { call_openpty(&mut master_fd, &mut slave_fd, &size) } != 0 {
            return Err(io::Error::last_os_error());
        }

        let shell_pid = spawn_shell(
            master_fd,
            slave_fd,
            listener.as_raw_fd(),
            ready_fd,
            restore.cwd.as_deref(),
        )?;
        close_fd(slave_fd);

        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        fs::write(directory.join("created_at"), created_at.to_string())?;
        fs::set_permissions(
            directory.join("created_at"),
            fs::Permissions::from_mode(0o600),
        )?;

        if let Some(id) = current_boot_id() {
            let _ = fs::write(directory.join("boot_id"), &id);
        }

        let mut history = History::new(size.ws_row, size.ws_col);
        if restore.restored {
            history.seed_restored(&restore.scrollback, restore.reboot_restored);
        }

        let reader = unsafe { File::from_raw_fd(master_fd) };
        let writer = reader.try_clone()?;
        let state = Arc::new(MasterState {
            name: Mutex::new(name),
            directory: Mutex::new(directory),
            created_at,
            shell_pid,
            pty: Mutex::new(writer),
            clients: Mutex::new(HashMap::new()),
            away: Mutex::new(HashSet::new()),
            devices: Mutex::new(HashMap::new()),
            activity: Mutex::new(None),
            front: Mutex::default(),
            renamed: Mutex::default(),
            went_quiet: Mutex::new(None),
            history: Mutex::new(history),
            notifications: Mutex::new(crate::relay::NotificationScanner::default()),
            relay: Mutex::new(crate::relay::Relay::default()),
            commands: Mutex::new(crate::relay::CommandWatch::default()),
            quiet: Mutex::new(crate::relay::QuietWatch::default()),
            status: Mutex::new(crate::status::ProgramStatus::default()),
            agent_baseline: Mutex::new(None),
            last_line: Mutex::new(crate::relay::LastLines::default()),
            program_writes: AtomicU64::new(0),
            quiet_announced: Mutex::new(crate::relay::QuietAnnounced::default()),
            watchers: Mutex::new(crate::relay::Watchers::default()),
            viewers: Mutex::new(Viewers::default()),
            shell_killed: AtomicBool::new(false),
            exiting: AtomicBool::new(false),
            listener_fd: listener.as_raw_fd(),
            binary: Binary::current(),
            upgrade_considered: Mutex::new(None),
        });
        crate::remember_shell(
            &state.directory.lock().expect("directory mutex poisoned"),
            state.shell_pid as u32,
        );
        spawn_persistence_thread(Arc::clone(&state));
        Ok((listener, reader, state))
    })();

    let (listener, reader, state) = match setup {
        Ok(value) => value,
        Err(_) => {
            write_ready(ready_fd, false);
            unsafe { libc::_exit(1) }
        }
    };

    write_ready(ready_fd, true);
    crate::presence::start_heartbeat();
    run_master(listener, reader, state);
}

fn redirect_stdio() -> io::Result<()> {
    let path = CString::new("/dev/null").expect("static string");
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    for target in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        if unsafe { libc::dup2(fd, target) } < 0 {
            close_fd(fd);
            return Err(io::Error::last_os_error());
        }
    }
    if fd > libc::STDERR_FILENO {
        close_fd(fd);
    }
    Ok(())
}

fn spawn_shell(
    master_fd: RawFd,
    slave_fd: RawFd,
    listener_fd: RawFd,
    ready_fd: RawFd,
    cwd: Option<&Path>,
) -> io::Result<libc::pid_t> {
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        close_fd(master_fd);
        close_fd(slave_fd);
        return Err(io::Error::last_os_error());
    }
    if pid != 0 {
        return Ok(pid);
    }

    close_fd(master_fd);
    close_fd(listener_fd);
    close_fd(ready_fd);
    if unsafe { libc::setsid() } < 0 {
        unsafe { libc::_exit(126) }
    }
    unsafe {
        libc::ioctl(slave_fd, libc::TIOCSCTTY as _, 0);
        libc::tcsetpgrp(slave_fd, libc::getpid());
    }
    for target in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        if unsafe { libc::dup2(slave_fd, target) } < 0 {
            unsafe { libc::_exit(126) }
        }
    }
    if slave_fd > libc::STDERR_FILENO {
        close_fd(slave_fd);
    }
    unsafe {
        libc::signal(libc::SIGHUP, libc::SIG_DFL);
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        libc::signal(libc::SIGINT, libc::SIG_DFL);
        libc::signal(libc::SIGTERM, libc::SIG_DFL);
    }

    if let Some(dir) = cwd
        && let Ok(dir_c) = CString::new(dir.as_os_str().as_bytes())
    {
        unsafe {
            libc::chdir(dir_c.as_ptr());
        }
    }

    let shell = env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_owned());
    let shell_c = match CString::new(shell.as_bytes()) {
        Ok(value) => value,
        Err(_) => unsafe { libc::_exit(126) },
    };
    let login = CString::new("-l").expect("static string");
    let argv = [shell_c.as_ptr(), login.as_ptr(), std::ptr::null()];
    unsafe {
        libc::execv(shell_c.as_ptr(), argv.as_ptr());
        libc::_exit(127)
    }
}

fn write_ready(fd: RawFd, ready: bool) {
    let byte = [u8::from(ready)];
    unsafe {
        libc::write(fd, byte.as_ptr().cast(), 1);
    }
    close_fd(fd);
}

fn run_master(listener: UnixListener, mut pty_reader: File, state: Arc<MasterState>) -> ! {
    let reader_state = Arc::clone(&state);
    thread::spawn(move || {
        let mut buffer = [0_u8; 8192];
        loop {
            match pty_reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => reader_state.program_output(&buffer[..count]),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.raw_os_error() == Some(libc::EIO) => break,
                Err(_) => break,
            }
        }
        reader_state.finish();
    });

    static NEXT_CLIENT_ID: AtomicU64 = AtomicU64::new(1);
    for connection in listener.incoming() {
        match connection {
            Ok(stream) => {
                // A connection costs two threads and a frame of buffer, so a
                // peer opening them in a loop must not exhaust the master.
                let Some(slot) = ClientSlot::acquire() else {
                    continue;
                };
                let id = NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed);
                let client_state = Arc::clone(&state);
                thread::spawn(move || {
                    let _slot = slot;
                    client_loop(id, stream, client_state)
                });
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    state.kill_shell();
    state.finish();
}

/// How long a connection may take to identify itself, and the concurrent
/// connection cap - see [`crate::HANDSHAKE_TIMEOUT`] / [`crate::MAX_CLIENTS`].
static ACTIVE_CLIENTS: AtomicUsize = AtomicUsize::new(0);

/// Holds one of the [`MAX_CLIENTS`] slots for as long as it is alive.
struct ClientSlot;

impl ClientSlot {
    fn acquire() -> Option<Self> {
        let taken = ACTIVE_CLIENTS.fetch_add(1, Ordering::SeqCst);
        if taken >= MAX_CLIENTS {
            ACTIVE_CLIENTS.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Self)
    }
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        ACTIVE_CLIENTS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Outbound half of one attached client.
///
/// A dedicated thread writes queued frames, so neither the history lock nor the
/// PTY reader waits on a slow socket. A client that falls too far behind is
/// dropped rather than allowed to stall the session.
struct ClientChannel {
    queue: Mutex<ClientQueue>,
    ready: Condvar,
    /// Second handle on the same socket, used to unblock the reader thread in
    /// [`client_loop`] once the writer gives up.
    shutdown: UnixStream,
}

impl ClientChannel {
    fn spawn(stream: UnixStream) -> io::Result<Arc<Self>> {
        let writer_stream = stream.try_clone()?;
        writer_stream.set_write_timeout(Some(CLIENT_WRITE_TIMEOUT))?;
        let channel = Arc::new(Self {
            queue: Mutex::new(ClientQueue::default()),
            ready: Condvar::new(),
            shutdown: stream,
        });
        let writer = Arc::clone(&channel);
        thread::spawn(move || writer.run(writer_stream));
        Ok(channel)
    }

    fn send(&self, kind: u8, payload: &[u8]) -> io::Result<()> {
        let mut queue = self.queue.lock().expect("client queue mutex poisoned");
        if queue.closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "client is disconnected",
            ));
        }
        if queue.bytes + payload.len() > crate::MAX_CLIENT_BACKLOG {
            drop(queue);
            self.close();
            return Err(io::Error::other("client is not keeping up"));
        }
        queue.bytes += payload.len();
        queue.frames.push_back((kind, payload.to_vec()));
        self.ready.notify_all();
        Ok(())
    }

    fn close(&self) {
        let mut queue = self.queue.lock().expect("client queue mutex poisoned");
        queue.closed = true;
        queue.frames.clear();
        queue.bytes = 0;
        drop(queue);
        self.ready.notify_all();
        let _ = self.shutdown.shutdown(std::net::Shutdown::Both);
    }

    /// Blocks until every queued frame has been written or [`deadline`] passes.
    fn drain(&self, deadline: Duration) {
        let end = Instant::now() + deadline;
        let mut queue = self.queue.lock().expect("client queue mutex poisoned");
        // `bytes` drops to zero only once a frame has left the socket; an
        // empty frame list alone would race the final write.
        while !queue.closed && queue.bytes > 0 {
            let Some(remaining) = end.checked_duration_since(Instant::now()) else {
                return;
            };
            let (next, timeout) = self
                .ready
                .wait_timeout(queue, remaining)
                .expect("client queue mutex poisoned");
            if timeout.timed_out() {
                return;
            }
            queue = next;
        }
    }

    fn run(&self, mut stream: UnixStream) {
        loop {
            let frame = {
                let mut queue = self.queue.lock().expect("client queue mutex poisoned");
                loop {
                    if let Some(frame) = queue.frames.pop_front() {
                        break frame;
                    }
                    if queue.closed {
                        return;
                    }
                    queue = self.ready.wait(queue).expect("client queue mutex poisoned");
                }
            };
            let written = send_frame(&mut stream, frame.0, &frame.1);
            // Counted only once the frame is out, so drain() and the backlog
            // limit cover bytes in flight. close() may have zeroed the count
            // meanwhile, so this has to saturate.
            let mut queue = self.queue.lock().expect("client queue mutex poisoned");
            queue.bytes = queue.bytes.saturating_sub(frame.1.len());
            drop(queue);
            self.ready.notify_all();
            if written.is_err() {
                self.close();
                return;
            }
        }
    }
}

struct MasterState {
    name: Mutex<String>,
    directory: Mutex<PathBuf>,
    created_at: u64,
    shell_pid: libc::pid_t,
    pty: Mutex<File>,
    clients: Mutex<HashMap<u64, Arc<ClientChannel>>>,
    /// Clients whose phone said it went to the background; see
    /// [`crate::FRAME_PRESENCE`].
    away: Mutex<HashSet<u64>>,
    /// What each client said about its device, by client id.
    devices: Mutex<HashMap<u64, String>>,
    /// What the session is doing, as last worked out by `track_activity`.
    activity: Mutex<Option<crate::Activity>>,
    /// The program in front, as the attached clients were last told.
    front: Mutex<crate::FrontProgram>,
    /// The name a rename gave the session, until its clients are told.
    renamed: Mutex<Option<String>>,
    /// The program that last went quiet and how much output there was then;
    /// still that program with no output since means it is waiting.
    went_quiet: Mutex<Option<(i32, u64)>>,
    history: Mutex<History>,
    /// Watches the output for notifications a program asks for, so one sent
    /// while nobody is attached can still go out through the relay.
    notifications: Mutex<crate::relay::NotificationScanner>,
    relay: Mutex<crate::relay::Relay>,
    /// Notices a long command ending, so it can be announced like a
    /// notification the program sent itself.
    commands: Mutex<crate::relay::CommandWatch>,
    /// Notices a program that worked for a while and then went quiet.
    quiet: Mutex<crate::relay::QuietWatch>,
    /// What the program in front says it is doing over OSC 7501, or through
    /// the hooks of an agent that runs `termphin-agent hook`.
    status: Mutex<crate::status::ProgramStatus>,
    /// The program in front and what it had running at rest - its MCP
    /// servers, say - so a finished turn names only what it started since.
    agent_baseline: Mutex<Option<(u32, std::collections::HashSet<u32>)>>,
    /// The last line each of the latest two commands wrote, with the
    /// process group it ran as, for the notification its end sends: read as
    /// it writes, since once it ends the shell's prompt - or the next
    /// command - covers it.
    last_line: Mutex<crate::relay::LastLines>,
    /// Pieces of output written while a program held the terminal, which
    /// tells whether it wrote anything after it was announced as quiet.
    program_writes: AtomicU64,
    quiet_announced: Mutex<crate::relay::QuietAnnounced>,
    /// When the last phone left, so a stop it was there to see is not
    /// announced once it has gone.
    watchers: Mutex<crate::relay::Watchers>,
    viewers: Mutex<Viewers>,
    /// Separate from [`Self::exiting`] on purpose: sharing one flag meant an
    /// explicit `kill` marked the session wound down, and [`Self::finish`]
    /// then skipped both the exit frame and the drain of the last output.
    shell_killed: AtomicBool,
    exiting: AtomicBool,
    /// The control socket, kept by fd so an upgrade can hand it to the
    /// binary it execs.
    listener_fd: RawFd,
    /// The binary this master runs, as it was on disk when it started, so a
    /// newer one installed over it is noticed.
    binary: Option<Binary>,
    /// The installed binary last considered for an upgrade, so one that
    /// cannot take the session over is not asked again every tick.
    upgrade_considered: Mutex<Option<(u64, u64)>>,
}

/// A binary on disk, by path and by the file it was when looked at.
#[derive(Clone)]
struct Binary {
    path: PathBuf,
    identity: (u64, u64),
}

impl Binary {
    /// The executable this process runs, while it is still what the path
    /// names.
    fn current() -> Option<Self> {
        let path = env::current_exe().ok()?;
        let identity = file_identity(&path)?;
        Some(Self { path, identity })
    }
}

fn file_identity(path: &Path) -> Option<(u64, u64)> {
    let metadata = fs::metadata(path).ok()?;
    Some((metadata.dev(), metadata.ino()))
}

impl MasterState {
    fn add_client(
        &self,
        id: u64,
        channel: Arc<ClientChannel>,
        replay: bool,
        resume: Option<OutputPosition>,
        client_rows: u16,
    ) -> io::Result<()> {
        // Held across both steps so output arriving mid-replay queues behind the
        // snapshot. Queueing never blocks, so a slow client cannot hold the PTY
        // reader hostage.
        let mut history = self.history.lock().expect("history mutex poisoned");
        channel.send(FRAME_OUTPUT, &crate::master_version_marker())?;
        channel.send(
            FRAME_OUTPUT,
            &self.front.lock().expect("front mutex poisoned").marker(),
        )?;
        let missed = resume.and_then(|position| history.output().since(position));
        if let Some(missed) = missed {
            for chunk in missed.chunks(REPLAY_CHUNK_SIZE) {
                channel.send(FRAME_OUTPUT, chunk)?;
            }
            let position = history.output().position();
            channel.send(FRAME_RESUME_DONE, &position.encode())?;
        } else if replay {
            for chunk in history.snapshot_for(client_rows).chunks(REPLAY_CHUNK_SIZE) {
                channel.send(FRAME_OUTPUT, chunk)?;
            }
            let position = history.output().position();
            channel.send(FRAME_REPLAY_DONE, &position.encode())?;
        }
        self.clients
            .lock()
            .expect("clients mutex poisoned")
            .insert(id, channel);
        Ok(())
    }

    /// Whether a phone is looking: a client attached and not away.
    fn present(&self, clients: &HashMap<u64, Arc<ClientChannel>>) -> bool {
        crate::anyone_present(
            clients.keys(),
            &self.away.lock().expect("away mutex poisoned"),
        )
    }

    /// A client's phone went away or came back. Once every client is away,
    /// the session is left as far as notifications go. One that comes back is
    /// sent [`PRESENCE_BACK_MARKER`] after whatever was queued for it.
    fn presence(&self, id: u64, away: bool) -> io::Result<()> {
        let clients = self.clients.lock().expect("clients mutex poisoned");
        let was_present = self.present(&clients);
        {
            let mut set = self.away.lock().expect("away mutex poisoned");
            if away {
                set.insert(id);
            } else {
                set.remove(&id);
            }
        }
        if was_present && !self.present(&clients) {
            self.watchers
                .lock()
                .expect("watchers mutex poisoned")
                .left(std::time::Instant::now());
        }
        if !away && let Some(channel) = clients.get(&id) {
            channel.send(FRAME_OUTPUT, PRESENCE_BACK_MARKER)?;
        }
        Ok(())
    }

    /// Records which device client [id] is and reports it, so the user's
    /// other devices see who is attached. Anything [`valid_device`] refuses
    /// is ignored rather than failing the client.
    fn device(&self, id: u64, payload: &[u8]) -> io::Result<()> {
        if let Ok(description) = std::str::from_utf8(payload)
            && crate::valid_device(description)
        {
            self.devices
                .lock()
                .expect("devices mutex poisoned")
                .insert(id, description.to_owned());
            crate::presence::report(None, false);
            if self.holder_is_same_device(id, description) {
                return self.take_control(id);
            }
            self.announce_control();
        }
        Ok(())
    }

    /// Whether the session is held by another connection of the device
    /// that client [id] says it is: one that dropped off the network and
    /// came back while its old connection still looks attached. That device
    /// takes the session back rather than watching its own ghost.
    fn holder_is_same_device(&self, id: u64, description: &str) -> bool {
        let holder = self
            .viewers
            .lock()
            .expect("viewers mutex poisoned")
            .holder();
        let Some(holder) = holder.filter(|&holder| holder != id) else {
            return false;
        };
        self.devices
            .lock()
            .expect("devices mutex poisoned")
            .get(&holder)
            .is_some_and(|held| crate::same_device(held, description))
    }

    /// Forgets client [id] and reports the session without it - after it is
    /// gone from the clients, or the report would still count it attached.
    fn remove_client(&self, id: u64) {
        self.away.lock().expect("away mutex poisoned").remove(&id);
        self.devices
            .lock()
            .expect("devices mutex poisoned")
            .remove(&id);
        let nobody_left = {
            let mut clients = self.clients.lock().expect("clients mutex poisoned");
            clients.remove(&id).is_some() && clients.is_empty()
        };
        if nobody_left {
            self.watchers
                .lock()
                .expect("watchers mutex poisoned")
                .left(std::time::Instant::now());
        }
        let back_to = self
            .viewers
            .lock()
            .expect("viewers mutex poisoned")
            .left(id);
        if let Some(size) = back_to {
            let _ = self.resize(to_winsize(size));
            self.announce_control();
        }
        crate::presence::report(None, false);
    }

    /// Client [id] attached at [size]. One that [joined] control while
    /// another client holds the session and is looking at it attaches as a
    /// viewer and leaves the size alone.
    fn attached_at(&self, id: u64, size: TermSize, joined: bool) -> io::Result<()> {
        let apply = {
            let away = self.away.lock().expect("away mutex poisoned");
            let mut viewers = self.viewers.lock().expect("viewers mutex poisoned");
            let held = viewers
                .holder()
                .is_some_and(|holder| holder != id && !away.contains(&holder));
            viewers.attached(id, size, joined, held)
        };
        if let Some(size) = apply {
            self.resize(to_winsize(size))?;
        }
        self.announce_control();
        crate::presence::report(None, false);
        Ok(())
    }

    fn resized_to(&self, id: u64, size: TermSize) -> io::Result<()> {
        let apply = self
            .viewers
            .lock()
            .expect("viewers mutex poisoned")
            .resized(id, size);
        match apply {
            Some(size) => {
                self.resize(to_winsize(size))?;
                self.announce_control();
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// Client [id] takes the session: its size is applied and every client
    /// that follows control hears who holds it now.
    fn take_control(&self, id: u64) -> io::Result<()> {
        let apply = self
            .viewers
            .lock()
            .expect("viewers mutex poisoned")
            .take(id);
        if let Some(size) = apply {
            self.resize(to_winsize(size))?;
            self.announce_control();
        }
        Ok(())
    }

    /// What `take`, `away` or `back` asked for a device: applied to its
    /// newest client for a take, to all of them for away and back.
    fn device_control(&self, payload: &[u8]) -> io::Result<()> {
        let (operation, device) = crate::parse_device_control(payload)?;
        let clients = crate::clients_of_device(
            self.devices.lock().expect("devices mutex poisoned").iter(),
            device,
        );
        let Some(&newest) = clients.first() else {
            return Err(invalid_input("no client of that device is attached"));
        };
        match operation {
            crate::DEVICE_TAKE => self.take_control(newest),
            operation => {
                for client in clients {
                    self.presence(client, operation == crate::DEVICE_AWAY)?;
                }
                Ok(())
            }
        }
    }

    /// Tells each client that joined control whether it holds the session,
    /// the size the session runs at and which device holds it.
    fn announce_control(&self) {
        let (holder, size, joined) = {
            let viewers = self.viewers.lock().expect("viewers mutex poisoned");
            let (Some(holder), Some(size)) = (viewers.holder(), viewers.size()) else {
                return;
            };
            (holder, size, viewers.joined().collect::<Vec<_>>())
        };
        if joined.is_empty() {
            return;
        }
        let device = self
            .devices
            .lock()
            .expect("devices mutex poisoned")
            .get(&holder)
            .cloned()
            .unwrap_or_default();
        let clients = self.clients.lock().expect("clients mutex poisoned");
        for id in joined {
            if let Some(channel) = clients.get(&id) {
                let _ = channel.send(
                    FRAME_CONTROL_STATE,
                    &encode_control_state(id == holder, size, &device),
                );
            }
        }
    }

    fn input_from(&self, id: u64, data: &[u8]) -> io::Result<()> {
        let typed = self
            .viewers
            .lock()
            .expect("viewers mutex poisoned")
            .typed(id);
        match typed {
            Typed::Drop => return Ok(()),
            Typed::Write(Some(size)) => {
                self.resize(to_winsize(size))?;
                self.announce_control();
            }
            Typed::Write(None) => {}
        }
        if !crate::relay::terminal_reply(data) {
            self.commands
                .lock()
                .expect("commands mutex poisoned")
                .typed(std::time::Instant::now());
            self.quiet.lock().expect("quiet mutex poisoned").typed();
            self.status_seen();
        }
        self.write_input(data)
    }

    /// Takes in what [sequences] - OSC 7501 the program wrote, or a hook
    /// sent - say: the support query is answered, so a program that asks
    /// first starts reporting, and each report goes to the session's
    /// records, announcing what it is due.
    fn program_status(&self, sequences: Vec<crate::status::Sequence>) {
        let mut changed = false;
        for sequence in sequences {
            match sequence {
                crate::status::Sequence::Query => {
                    let _ = self.write_input(&crate::status::query_reply());
                }
                crate::status::Sequence::Report(report) => {
                    changed = true;
                    if report.state == Some(crate::status::ProgramState::Idle) {
                        self.note_agent_at_rest();
                    }
                    let front = self.agent_root().and_then(|root| i32::try_from(root).ok());
                    self.front.lock().expect("front mutex poisoned").reported(
                        front,
                        std::time::Instant::now(),
                        &report,
                    );
                    let event = self
                        .status
                        .lock()
                        .expect("status mutex poisoned")
                        .apply(report, std::time::Instant::now());
                    if let Some(event) = event {
                        self.announce_program(&event);
                    }
                }
            }
        }
        if changed {
            self.quiet.lock().expect("quiet mutex poisoned").notified();
            self.refresh_activity();
        }
    }

    /// Tells what a program reported - blocked, done, failed - as the
    /// master's own notification, naming the program in front when it gave
    /// no name of its own.
    fn announce_program(&self, event: &crate::status::StatusEvent) {
        let fd = self.pty.lock().expect("pty mutex poisoned").as_raw_fd();
        let group = unsafe { libc::tcgetpgrp(fd) };
        let fallback = (group > 0 && group != self.shell_pid)
            .then(|| command_name(group))
            .flatten();
        let root = self.agent_root();
        let mut event = event.clone();
        let mut still = None;
        if let (crate::status::StatusEvent::Done { app, msg }, Some(root)) = (&mut event, root) {
            if msg.is_none()
                && let Some(app) = app.as_deref()
            {
                *msg =
                    crate::insight::last_reply(app, crate::platform::process_cwd(root).as_deref())
                        .and_then(|said| crate::status::last_sentences(&said));
            }
            let baseline = self
                .agent_baseline
                .lock()
                .expect("agent baseline mutex poisoned")
                .clone()
                .filter(|(at, _)| *at == root);
            if let Some((_, baseline)) = baseline {
                let parents = crate::platform::process_parents();
                let (names, more) = crate::insight::still_running(
                    &parents,
                    root,
                    &baseline,
                    crate::platform::process_label,
                    crate::platform::process_program,
                );
                still = crate::insight::still_running_line(&names, more);
            }
        }
        self.broadcast_output(&crate::relay::status_notice(
            &event,
            fallback.as_deref(),
            still.as_deref(),
        ));
    }

    /// The program in front said it is at rest: what it has running now is
    /// its own - MCP servers and the like - and not news when a turn ends.
    fn note_agent_at_rest(&self) {
        let Some(root) = self.agent_root() else {
            return;
        };
        let parents = crate::platform::process_parents();
        let now = crate::insight::descendants(&parents, root);
        let mut baseline = self
            .agent_baseline
            .lock()
            .expect("agent baseline mutex poisoned");
        match baseline.as_mut() {
            Some((at, known)) if *at == root => known.extend(now),
            _ => *baseline = Some((root, now)),
        }
    }

    /// The process leading the program in front, when one other than the
    /// shell has the terminal.
    fn agent_root(&self) -> Option<u32> {
        let fd = self.pty.lock().expect("pty mutex poisoned").as_raw_fd();
        let group = unsafe { libc::tcgetpgrp(fd) };
        (group > 0 && group != self.shell_pid).then_some(group as u32)
    }

    /// The user is at the session: what a program finished or failed has
    /// been seen, and no longer shows.
    fn status_seen(&self) {
        let mut status = self.status.lock().expect("status mutex poisoned");
        if !status.reporting() {
            return;
        }
        status.seen();
        drop(status);
        self.refresh_activity();
    }

    /// Works the session's activity out again now, rather than at the next
    /// poll, after the program said something about itself.
    fn refresh_activity(&self) {
        let fd = self.pty.lock().expect("pty mutex poisoned").as_raw_fd();
        let group = unsafe { libc::tcgetpgrp(fd) };
        let writes = self.program_writes.load(Ordering::SeqCst);
        self.track_activity(group, writes, std::time::Instant::now());
    }

    /// Looks at which process group has the terminal and, when a long
    /// command has just given it back to the shell, writes the
    /// notification into the session's output: an attached app shows it,
    /// and with nobody attached the scanner hands it to the relay.
    fn watch_command(&self) {
        let held = self
            .status
            .lock()
            .expect("status mutex poisoned")
            .due(std::time::Instant::now());
        if let Some(event) = held {
            self.announce_program(&event);
        }
        let fd = self.pty.lock().expect("pty mutex poisoned").as_raw_fd();
        let group = unsafe { libc::tcgetpgrp(fd) };
        let finished = self
            .commands
            .lock()
            .expect("commands mutex poisoned")
            .observe(
                (group > 0).then_some(group),
                self.shell_pid,
                std::time::Instant::now(),
                command_name,
            );
        let now = std::time::Instant::now();
        let writes = self.program_writes.load(Ordering::SeqCst);
        let attached = self.present(&self.clients.lock().expect("clients mutex poisoned"));
        let ended_at = now.checked_sub(crate::CWD_POLL_INTERVAL).unwrap_or(now);
        let finished = finished.filter(|finished| {
            !self
                .quiet_announced
                .lock()
                .expect("quiet announced mutex poisoned")
                .covers(finished.group, writes)
                && !self
                    .watchers
                    .lock()
                    .expect("watchers mutex poisoned")
                    .saw(ended_at, attached)
        });
        if let Some(mut finished) = finished {
            finished.line = self
                .last_line
                .lock()
                .expect("last line mutex poisoned")
                .take(finished.group);
            self.broadcast_output(&finished.sequence());
        }
        let quiet = self.quiet.lock().expect("quiet mutex poisoned").check(
            (group > 0).then_some(group),
            self.shell_pid,
            std::time::Instant::now(),
            command_name,
        );
        let quiet = quiet.filter(|_| {
            !self
                .status
                .lock()
                .expect("status mutex poisoned")
                .reporting()
        });
        if let Some(mut quiet) = quiet {
            quiet.line = self
                .history
                .lock()
                .expect("history mutex poisoned")
                .screen_line(crate::relay::Pick::Showing);
            let asks = quiet
                .line
                .as_deref()
                .is_some_and(crate::relay::asks_something);
            if asks || terminal_waits_for_keys(self) {
                *self.went_quiet.lock().expect("went quiet mutex poisoned") =
                    Some((quiet.group, writes));
            }
            let seen = self
                .watchers
                .lock()
                .expect("watchers mutex poisoned")
                .saw(quiet.stopped_at, attached);
            if !seen && (asks || terminal_waits_for_keys(self)) {
                self.quiet_announced
                    .lock()
                    .expect("quiet announced mutex poisoned")
                    .announced(quiet.group, writes);
                self.broadcast_output(&quiet.sequence());
            }
        }
        self.track_front(group, true);
        self.track_activity(group, writes, std::time::Instant::now());
    }

    /// Tells the attached clients when another program took the terminal,
    /// or the shell got it back. The marker goes into the output, so it
    /// waits for a place between two sequences of the program's own. With
    /// nobody there the name is not looked up [`again`]: in tmux that takes
    /// asking its server.
    fn track_front(&self, group: i32, again: bool) {
        let group = (group > 0 && group != self.shell_pid).then_some(group);
        let again = again && self.present(&self.clients.lock().expect("clients mutex poisoned"));
        let asks = self.front.lock().expect("front mutex poisoned").asks_name(
            group,
            std::time::Instant::now(),
            again,
        );
        let name = group
            .filter(|_| asks)
            .map(|group| tmux_command(group).or_else(|| command_name(group)));
        if !self
            .history
            .lock()
            .expect("history mutex poisoned")
            .between_sequences()
        {
            return;
        }
        let renamed = self.renamed.lock().expect("renamed mutex poisoned").take();
        if let Some(name) = renamed {
            self.broadcast_output(&crate::name_marker(&name));
        }
        let marker = {
            let mut front = self.front.lock().expect("front mutex poisoned");
            if let Some(name) = name {
                front.named(group, name.as_deref());
            }
            front.news()
        };
        if let Some(marker) = marker {
            self.broadcast_output(&marker);
        }
    }

    /// Works out what the session is doing and reports it when that changed,
    /// so the user's apps show it on the session's row.
    fn track_activity(&self, group: i32, writes: u64, now: std::time::Instant) {
        let program = {
            let mut status = self.status.lock().expect("status mutex poisoned");
            if group <= 0 || group == self.shell_pid {
                status.program_ended();
            }
            status.summary()
        };
        let activity = if group <= 0 || group == self.shell_pid {
            crate::Activity {
                state: crate::ActivityState::Idle,
                command: None,
                program,
            }
        } else {
            let working = self
                .quiet
                .lock()
                .expect("quiet mutex poisoned")
                .working(now);
            let waiting = !working
                && *self.went_quiet.lock().expect("went quiet mutex poisoned")
                    == Some((group, writes));
            let reported = program.as_ref().map(|program| program.state);
            crate::Activity {
                state: match reported {
                    Some(crate::status::ProgramState::Blocked) => crate::ActivityState::Waiting,
                    Some(crate::status::ProgramState::Working) => crate::ActivityState::Working,
                    Some(_) => crate::ActivityState::Running,
                    None if working => crate::ActivityState::Working,
                    None if waiting => crate::ActivityState::Waiting,
                    None => crate::ActivityState::Running,
                },
                command: command_name(group),
                program,
            }
        };
        let changed = {
            let mut current = self.activity.lock().expect("activity mutex poisoned");
            let changed = current.as_ref() != Some(&activity);
            *current = Some(activity);
            changed
        };
        if changed {
            crate::presence::report(None, false);
        }
    }

    /// What the session's program wrote, as opposed to what the master adds
    /// to the output itself.
    fn program_output(&self, data: &[u8]) {
        self.quiet
            .lock()
            .expect("quiet mutex poisoned")
            .output(std::time::Instant::now());
        let sequences = self.broadcast_output(data);
        if !sequences.is_empty() {
            self.program_status(sequences);
        }
        let fd = self.pty.lock().expect("pty mutex poisoned").as_raw_fd();
        let group = unsafe { libc::tcgetpgrp(fd) };
        self.track_front(group, false);
        if group <= 0 || group == self.shell_pid {
            return;
        }
        self.program_writes.fetch_add(1, Ordering::SeqCst);
        if !crate::relay::writes_text(data) {
            return;
        }
        let line = self
            .history
            .lock()
            .expect("history mutex poisoned")
            .screen_line(crate::relay::Pick::Written);
        if let Some(line) = line {
            self.last_line
                .lock()
                .expect("last line mutex poisoned")
                .wrote(group, line);
        }
    }

    /// Sends [data] to every attached client and into the history, and
    /// relays the notifications in it while nobody is there to see them.
    /// Returns the program status sequences in it, for
    /// [`Self::program_status`] once nothing here is held.
    fn broadcast_output(&self, data: &[u8]) -> Vec<crate::status::Sequence> {
        let mut history = self.history.lock().expect("history mutex poisoned");
        history.push(data);
        let (mut found, sequences) = {
            let mut scanner = self
                .notifications
                .lock()
                .expect("notifications mutex poisoned");
            let found = scanner.feed(data);
            (found, scanner.take_status())
        };
        if !found.is_empty() {
            self.quiet.lock().expect("quiet mutex poisoned").notified();
        }
        if self
            .status
            .lock()
            .expect("status mutex poisoned")
            .reporting()
        {
            found.retain(|notice| notice.kind.is_some());
        }
        let clients = self.clients.lock().expect("clients mutex poisoned");
        if !self.present(&clients) {
            let name = self.name.lock().expect("name mutex poisoned").clone();
            let mut relay = self.relay.lock().expect("relay mutex poisoned");
            for notice in &found {
                relay.send(notice, &name);
            }
        }
        if clients.is_empty() {
            return sequences;
        }
        let failed = clients
            .iter()
            .filter_map(|(id, channel)| channel.send(FRAME_OUTPUT, data).err().map(|_| *id))
            .collect::<Vec<_>>();
        drop(clients);
        drop(history);
        if !failed.is_empty() {
            let mut clients = self.clients.lock().expect("clients mutex poisoned");
            for id in failed {
                clients.remove(&id);
            }
        }
        sequences
    }

    fn write_input(&self, data: &[u8]) -> io::Result<()> {
        self.pty.lock().expect("pty mutex poisoned").write_all(data)
    }

    fn window_size(&self) -> Option<libc::winsize> {
        let fd = self.pty.lock().expect("pty mutex poisoned").as_raw_fd();
        let mut size = unsafe { std::mem::zeroed::<libc::winsize>() };
        (unsafe { libc::ioctl(fd, libc::TIOCGWINSZ as _, &mut size) } == 0).then_some(size)
    }

    fn set_window_size(&self, size: libc::winsize) -> io::Result<()> {
        let fd = self.pty.lock().expect("pty mutex poisoned").as_raw_fd();
        if unsafe { libc::ioctl(fd, libc::TIOCSWINSZ as _, &size) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Applies [`size`] to the PTY. Returns whether it actually changed -
    /// the kernel only raises SIGWINCH on a real change, which is what tells
    /// a full-screen app to repaint.
    fn resize(&self, size: libc::winsize) -> io::Result<bool> {
        let previous = self.window_size();
        let changed = previous
            .map(|current| current.ws_row != size.ws_row || current.ws_col != size.ws_col)
            .unwrap_or(true);
        self.set_window_size(size)?;
        if changed {
            self.history
                .lock()
                .expect("history mutex poisoned")
                .resize(size.ws_row, size.ws_col);
            unsafe {
                libc::kill(-self.shell_pid, libc::SIGWINCH);
            }
        }
        Ok(changed)
    }

    fn status(&self) -> String {
        let name = self.name.lock().expect("name mutex poisoned");
        let attached = self.clients.lock().expect("clients mutex poisoned").len();
        let devices = devices_field(
            self.devices
                .lock()
                .expect("devices mutex poisoned")
                .values(),
        );
        let (activity, program) = self
            .activity
            .lock()
            .expect("activity mutex poisoned")
            .as_ref()
            .map(|activity| (activity.field(), activity.program_field()))
            .unwrap_or_default();
        format!(
            "{name}\t1\t{}\t{attached}\t{devices}\t{activity}\t{program}",
            self.created_at
        )
    }

    fn rename(&self, new_name: &str) -> io::Result<()> {
        validate_name(new_name)?;
        let _lock = CreationLock::acquire()?;
        let mut directory = self.directory.lock().expect("directory mutex poisoned");
        let destination = base_dir()?.join(new_name);
        if destination.exists() {
            match probe_socket(&destination.join("control.sock")) {
                Probe::Listening(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "session name is already in use",
                    ));
                }
                Probe::Unknown(error) => return Err(error),
                // A directory left behind by a session that never shut down
                // cleanly (SIGKILL, power loss, ...) - nothing is listening on
                // its socket, so the name is free to reclaim rather than stuck
                // forever. Mirrors the same self-heal `connect_or_create` does
                // on attach.
                Probe::Absent => fs::remove_dir_all(&destination)?,
            }
        }
        fs::rename(&*directory, &destination)?;
        *directory = destination;
        *self.name.lock().expect("name mutex poisoned") = new_name.to_owned();
        *self.renamed.lock().expect("renamed mutex poisoned") = Some(new_name.to_owned());
        crate::presence::report(None, false);
        Ok(())
    }

    fn kill_shell(&self) {
        if self.shell_killed.swap(true, Ordering::SeqCst) {
            return;
        }
        unsafe {
            libc::kill(-self.shell_pid, libc::SIGHUP);
        }
        let pid = self.shell_pid;
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(2));
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        });
    }

    fn flush_restore_state(&self, last_cwd: &mut Option<PathBuf>, force_scrollback: bool) {
        let directory = self
            .directory
            .lock()
            .expect("directory mutex poisoned")
            .clone();
        if let Some(cwd) = shell_cwd(self.shell_pid)
            && last_cwd.as_deref() != Some(cwd.as_path())
        {
            let _ = fs::write(directory.join("cwd"), cwd.as_os_str().as_bytes());
            *last_cwd = Some(cwd);
        }
        if force_scrollback {
            let snapshot = {
                let mut history = self.history.lock().expect("history mutex poisoned");
                history.take_unsaved().then(|| history.snapshot())
            };
            if let Some(snapshot) = snapshot {
                let _ = fs::write(directory.join("scrollback"), snapshot);
            }
        }
    }

    /// Takes a newer binary installed over this one into use, in place:
    /// the master execs it, handing over the terminal, the control socket
    /// and what the history and output log hold, and the shell - its child
    /// either way - runs on as if nothing happened.
    ///
    /// Only while nobody is attached, so no one is cut off, and only to a
    /// later version that says it can take a session over. One that cannot
    /// is noted and left alone until something else is installed.
    fn upgrade_if_installed(&self) {
        let Some(binary) = &self.binary else {
            return;
        };
        let Some(installed) = file_identity(&binary.path) else {
            return;
        };
        if installed == binary.identity {
            return;
        }
        {
            let mut considered = self
                .upgrade_considered
                .lock()
                .expect("upgrade mutex poisoned");
            if *considered == Some(installed) {
                return;
            }
            *considered = Some(installed);
        }
        if !self
            .clients
            .lock()
            .expect("clients mutex poisoned")
            .is_empty()
        {
            *self
                .upgrade_considered
                .lock()
                .expect("upgrade mutex poisoned") = None;
            return;
        }
        if !can_take_over(&binary.path) {
            return;
        }
        let _ = self.exec_into(&binary.path);
    }

    /// Writes the handover and execs [path]. Returns only if that failed,
    /// with the session left as it was.
    fn exec_into(&self, path: &Path) -> io::Result<()> {
        let clients = self.clients.lock().expect("clients mutex poisoned");
        if !clients.is_empty() {
            return Ok(());
        }
        let history = self.history.lock().expect("history mutex poisoned");
        let pty_fd = self.pty.lock().expect("pty mutex poisoned").as_raw_fd();
        let name = self.name.lock().expect("name mutex poisoned").clone();
        let directory = self
            .directory
            .lock()
            .expect("directory mutex poisoned")
            .clone();
        let (epoch, total, output) = history.output().parts();
        let handover = Handover {
            name: name.clone(),
            created_at: self.created_at,
            shell_pid: self.shell_pid,
            epoch,
            total,
            restored: history.restored(),
        };
        let mut screen_history = history;
        let screen = screen_history.snapshot();
        write_private(&directory.join(HANDOVER_FILE), handover.encode().as_bytes())?;
        write_private(&directory.join(HANDOVER_SCREEN_FILE), &screen)?;
        write_private(&directory.join(HANDOVER_OUTPUT_FILE), &output)?;

        let path_c = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| invalid_input("binary path has a NUL byte"))?;
        let args = [
            CString::new("termphin-agent").expect("static string"),
            CString::new("__master-resume").expect("static string"),
            CString::new(name).map_err(|_| invalid_input("name has a NUL byte"))?,
            CString::new(pty_fd.to_string()).expect("digits"),
            CString::new(self.listener_fd.to_string()).expect("digits"),
        ];
        let mut argv = args.iter().map(|arg| arg.as_ptr()).collect::<Vec<_>>();
        argv.push(std::ptr::null());
        set_cloexec(pty_fd, false);
        set_cloexec(self.listener_fd, false);
        unsafe {
            libc::execv(path_c.as_ptr(), argv.as_ptr());
        }
        let error = io::Error::last_os_error();
        set_cloexec(pty_fd, true);
        set_cloexec(self.listener_fd, true);
        for file in [HANDOVER_FILE, HANDOVER_SCREEN_FILE, HANDOVER_OUTPUT_FILE] {
            let _ = fs::remove_file(directory.join(file));
        }
        drop(screen_history);
        drop(clients);
        Err(error)
    }

    fn finish(&self) -> ! {
        if !self.exiting.swap(true, Ordering::SeqCst) {
            let writers = self
                .clients
                .lock()
                .expect("clients mutex poisoned")
                .values()
                .cloned()
                .collect::<Vec<_>>();
            for writer in &writers {
                let _ = writer.send(FRAME_EXIT, &[]);
            }
            // Background threads do the writing, so give them a moment before
            // the process exits and takes the sockets down.
            for writer in &writers {
                writer.drain(Duration::from_secs(2));
            }
        }
        unsafe {
            libc::waitpid(self.shell_pid, std::ptr::null_mut(), 0);
        }
        let directory = self
            .directory
            .lock()
            .expect("directory mutex poisoned")
            .clone();
        let name = self.name.lock().expect("name mutex poisoned").clone();
        let _ = fs::remove_dir_all(directory);
        crate::presence::report(Some(&name), true);
        process::exit(0)
    }
}

fn client_loop(id: u64, mut stream: UnixStream, state: Arc<MasterState>) {
    let writer = match stream.try_clone().and_then(ClientChannel::spawn) {
        Ok(writer) => writer,
        Err(_) => return,
    };
    // Bounded until attach, so a peer that stalls mid-frame cannot hold a
    // thread and its buffer forever.
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let mut attached = false;
    let mut replay_requested = false;
    let mut resume_from = None;
    let mut joined = false;

    while let Ok((kind, payload)) = read_frame(&mut stream) {
        let outcome = match kind {
            FRAME_CONTROL if !attached && payload == [CONTROL_JOIN] => {
                joined = true;
                Ok(())
            }
            FRAME_CONTROL if attached && payload == [CONTROL_TAKE] => state.take_control(id),
            FRAME_DEVICE_CONTROL if !attached => state
                .device_control(&payload)
                .and_then(|_| writer.send(FRAME_OK, &[])),
            crate::FRAME_PROGRAM_STATUS if !attached => {
                if let Some(report @ crate::status::Sequence::Report(_)) =
                    crate::status::parse(&payload)
                {
                    state.program_status(vec![report]);
                }
                writer.send(FRAME_OK, &[])
            }
            FRAME_HISTORY if !attached => {
                replay_requested = true;
                Ok(())
            }
            FRAME_RESUME if !attached => OutputPosition::decode(&payload).map(|position| {
                resume_from = Some(position);
            }),
            FRAME_ATTACH => decode_size(&payload).and_then(|size| {
                if !attached {
                    attached = true;
                    // An attached client may idle for hours between keystrokes.
                    let _ = stream.set_read_timeout(None);
                    state.add_client(
                        id,
                        Arc::clone(&writer),
                        replay_requested,
                        resume_from,
                        size.rows,
                    )?;
                    state.status_seen();
                }
                state.attached_at(id, size, joined)
            }),
            FRAME_INPUT if attached => state.input_from(id, &payload),
            FRAME_PRESENCE if attached => state.presence(id, payload.first() == Some(&1)),
            FRAME_DEVICE if attached => state.device(id, &payload),
            FRAME_RESIZE if attached => {
                decode_size(&payload).and_then(|size| state.resized_to(id, size))
            }
            FRAME_STATUS => writer.send(FRAME_STATUS_RESPONSE, state.status().as_bytes()),
            FRAME_RENAME => match String::from_utf8(payload) {
                Ok(name) => state
                    .rename(&name)
                    .and_then(|_| writer.send(FRAME_OK, state.status().as_bytes())),
                Err(_) => Err(invalid_input("session name is not valid UTF-8")),
            },
            FRAME_KILL => {
                let response = writer.send(FRAME_OK, &[]);
                state.kill_shell();
                response
            }
            _ => Err(invalid_input("invalid protocol frame")),
        };
        if let Err(error) = outcome {
            let _ = writer.send(FRAME_ERROR, error.to_string().as_bytes());
            if kind == FRAME_ATTACH || kind == FRAME_INPUT || kind == FRAME_RESIZE {
                writer.drain(Duration::from_secs(2));
                break;
            }
        }
    }
    if attached {
        state.remove_client(id);
    }
    writer.close();
}

/// Drops the leftovers of sessions nobody came back for. A master that exits
/// cleanly removes its own directory; one that goes down with the machine
/// cannot, and what it leaves behind - cwd, boot id, scrollback - is only
/// kept so the next attach can restore from it. Swept from `list` because
/// that is the command the app runs regularly, and never on a hot path.
fn sweep_abandoned_sessions(base: &Path) {
    let Ok(entries) = fs::read_dir(base) else {
        return;
    };
    let now = SystemTime::now();
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        // A live master answers on its socket, whatever the timestamps say.
        if !matches!(probe_socket(&path.join("control.sock")), Probe::Absent) {
            continue;
        }
        let modified = fs::metadata(path.join("scrollback"))
            .or_else(|_| fs::metadata(path.join("created_at")))
            .or_else(|_| fs::metadata(&path))
            .and_then(|metadata| metadata.modified());
        if let Ok(modified) = modified
            && crate::is_abandoned(modified, now)
        {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

/// Session directories with no master answering on their socket - kept
/// for restoring - and when each session was created.
pub(crate) fn restorable_sessions() -> Vec<(String, u64)> {
    let Ok(base) = base_dir() else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(base) else {
        return Vec::new();
    };
    let mut restorable = entries
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false))
        .filter(|entry| {
            matches!(
                probe_socket(&entry.path().join("control.sock")),
                Probe::Absent
            )
        })
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            validate_name(&name).ok()?;
            let created_at = fs::read_to_string(entry.path().join("created_at"))
                .ok()
                .and_then(|text| text.trim().parse().ok())
                .unwrap_or(0);
            Some((name, created_at))
        })
        .collect::<Vec<_>>();
    restorable.sort();
    restorable
}

pub(crate) fn list_command() -> io::Result<()> {
    for status in session_statuses()? {
        println!("{status}");
    }
    Ok(())
}

pub(crate) fn session_statuses() -> io::Result<Vec<String>> {
    let base = prepare_base_dir()?;
    sweep_abandoned_sessions(&base);
    let mut directories = fs::read_dir(base)?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false))
        .collect::<Vec<_>>();
    directories.sort_by_key(|entry| entry.file_name());

    let mut statuses = Vec::new();
    for directory in directories {
        // One unhealthy session must not hide the others, so every step here
        // is skipped past rather than propagated.
        let Probe::Listening(mut stream) = probe_socket(&directory.path().join("control.sock"))
        else {
            continue;
        };
        if stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .and_then(|_| stream.set_write_timeout(Some(Duration::from_secs(2))))
            .and_then(|_| send_frame(&mut stream, FRAME_STATUS, &[]))
            .is_err()
        {
            continue;
        }
        if let Ok((FRAME_STATUS_RESPONSE, payload)) = read_frame(&mut stream)
            && let Ok(status) = String::from_utf8(payload)
        {
            statuses.push(status);
        }
    }
    Ok(statuses)
}

pub(crate) fn rename_command(old_name: &str, new_name: &str) -> io::Result<()> {
    validate_name(new_name)?;
    control_command(old_name, FRAME_RENAME, new_name.as_bytes())
}

/// `take`, `away` and `back`: a [`crate::FRAME_DEVICE_CONTROL`] sent to the
/// session's master.
pub(crate) fn device_command(name: &str, payload: &[u8]) -> io::Result<()> {
    control_command(name, FRAME_DEVICE_CONTROL, payload)
}

/// Where the session directories are, for finding one by its id.
pub(crate) fn sessions_dir() -> io::Result<PathBuf> {
    base_dir()
}

/// Every process's parent, child to parent: `/proc` on Linux, `ps`
/// elsewhere. Empty when neither answers.
pub(crate) fn process_parents() -> HashMap<u32, u32> {
    let mut parents = HashMap::new();
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            if let Some(parent) = parent_of(pid) {
                parents.insert(pid, parent);
            }
        }
        if !parents.is_empty() {
            return parents;
        }
    }
    let Ok(output) = std::process::Command::new("ps")
        .args(["-axo", "pid=,ppid="])
        .output()
    else {
        return parents;
    };
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let mut fields = line.split_whitespace();
        if let (Some(Ok(pid)), Some(Ok(parent))) = (
            fields.next().map(str::parse::<u32>),
            fields.next().map(str::parse::<u32>),
        ) {
            parents.insert(pid, parent);
        }
    }
    parents
}

/// The working directory of process [pid], where the system says (Linux).
pub(crate) fn process_cwd(pid: u32) -> Option<PathBuf> {
    fs::read_link(format!("/proc/{pid}/cwd")).ok()
}

/// How notifications name the command process [pid] runs.
pub(crate) fn process_label(pid: u32) -> Option<String> {
    command_name(pid as i32)
}

/// The program file process [pid] runs, by its name alone: `comm` on
/// Linux, `ps` elsewhere.
pub(crate) fn process_program(pid: u32) -> Option<String> {
    if let Ok(name) = fs::read_to_string(format!("/proc/{pid}/comm")) {
        return Some(name.trim().to_owned()).filter(|name| !name.is_empty());
    }
    let output = std::process::Command::new("ps")
        .args(["-o", "comm=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    let name = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    (!name.is_empty()).then_some(name)
}

/// This process and the ones above it, nearest first, for finding the
/// session a hook runs in by its shell: `/proc` on Linux, `ps` elsewhere.
pub(crate) fn ancestors() -> Vec<u32> {
    let mut chain = vec![std::process::id()];
    while chain.len() < 64 {
        let current = *chain.last().expect("never empty");
        let Some(parent) =
            parent_of(current).filter(|parent| *parent > 0 && !chain.contains(parent))
        else {
            break;
        };
        chain.push(parent);
    }
    chain
}

fn parent_of(pid: u32) -> Option<u32> {
    if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
        let after = &stat[stat.rfind(')')? + 1..];
        return after.split_whitespace().nth(1)?.parse().ok();
    }
    let output = std::process::Command::new("ps")
        .args(["-o", "ppid=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    String::from_utf8_lossy(&output.stdout).trim().parse().ok()
}

/// `hook`: a program status report from an agent's hook, sent to the
/// session's master as if the program had written it.
pub(crate) fn program_status_command(name: &str, body: &[u8]) -> io::Result<()> {
    control_command(name, crate::FRAME_PROGRAM_STATUS, body)
}

/// Brings [name] back without attaching: a master that a restart stopped
/// comes up from what it left on disk, then waits for a client.
pub(crate) fn start_detached(name: &str) -> io::Result<()> {
    connect_or_create(name, to_winsize(TermSize { cols: 80, rows: 24 })).map(drop)
}

pub(crate) fn kill_command(name: &str) -> io::Result<()> {
    control_command(name, FRAME_KILL, &[])
}

fn control_command(name: &str, kind: u8, payload: &[u8]) -> io::Result<()> {
    let mut stream = UnixStream::connect(socket_path(name)?)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    send_frame(&mut stream, kind, payload)?;
    match read_frame(&mut stream)? {
        (FRAME_OK, _) => Ok(()),
        (FRAME_ERROR, message) => Err(io::Error::other(
            String::from_utf8_lossy(&message).into_owned(),
        )),
        _ => Err(io::Error::other("invalid response from session master")),
    }
}

/// The output position a master sent with its end-of-replay frame, as a
/// marker the app reads. Masters that predate positions send none.
fn write_offset(output: &mut impl Write, payload: &[u8]) -> io::Result<()> {
    match OutputPosition::decode(payload) {
        Ok(position) => output.write_all(&offset_marker(position)),
        Err(_) => Ok(()),
    }
}

fn bridge_terminal(
    directory: Option<u64>,
    mut stream: UnixStream,
    replay_requested: bool,
    optional_frames: usize,
    mut detach_key: Option<DetachKey>,
) -> io::Result<Attachment> {
    let socket_fd = stream.as_raw_fd();
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut buffer = [0_u8; 8192];
    let mut tolerated_legacy_errors = optional_frames;
    let mut painted = false;
    let mut presence = PresenceKeys::default();

    loop {
        if RESIZE_PENDING.swap(false, Ordering::SeqCst) {
            send_frame(
                &mut stream,
                FRAME_RESIZE,
                &encode_size(from_winsize(terminal_size(libc::STDIN_FILENO))),
            )?;
        }

        let mut poll_fds = [
            libc::pollfd {
                fd: libc::STDIN_FILENO,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: socket_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let result = unsafe { libc::poll(poll_fds.as_mut_ptr(), poll_fds.len() as _, -1) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }

        if poll_fds[0].revents & libc::POLLIN != 0 {
            let count = input.read(&mut buffer)?;
            if count == 0 {
                return Ok(Attachment::Finished);
            }
            let (typed, moves) = presence.feed(&buffer[..count]);
            for event in moves {
                match event {
                    PresenceEvent::Away => send_frame(&mut stream, FRAME_PRESENCE, &[1])?,
                    PresenceEvent::Back => send_frame(&mut stream, FRAME_PRESENCE, &[0])?,
                    PresenceEvent::Device(description) => {
                        send_frame(&mut stream, FRAME_DEVICE, description.as_bytes())?
                    }
                    PresenceEvent::TakeControl => {
                        send_frame(&mut stream, FRAME_CONTROL, &[CONTROL_TAKE])?;
                        tolerated_legacy_errors += 1;
                    }
                    PresenceEvent::Resize(size) => {
                        send_frame(&mut stream, FRAME_RESIZE, &encode_size(size))?
                    }
                }
            }
            match detach_key.as_mut() {
                None if typed.is_empty() => {}
                None => send_frame(&mut stream, FRAME_INPUT, &typed)?,
                Some(key) => {
                    let (forward, detached) = key.feed(&typed);
                    if !forward.is_empty() {
                        send_frame(&mut stream, FRAME_INPUT, &forward)?;
                    }
                    if detached {
                        return Ok(Attachment::Detached);
                    }
                }
            }
        }
        if poll_fds[0].revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            return Ok(Attachment::Finished);
        }

        if poll_fds[1].revents != 0 {
            let frame = match frame_from_master(&mut stream) {
                Ok(frame) => frame,
                // An older master drops the connection outright instead of
                // reporting that the history did not fit in one frame. With
                // nothing painted yet, a plain attach is still worth trying.
                Err(_) if replay_requested && !painted => {
                    return Ok(Attachment::ReplayRejected);
                }
                Err(error) => return let_go(&base_dir()?, directory, error),
            };
            match frame {
                (FRAME_OUTPUT, data) => {
                    painted = true;
                    output.write_all(&data)?;
                    output.flush()?;
                }
                (FRAME_REPLAY_DONE, total) => {
                    // Writing the marker counts as painting: a retry without
                    // the replay would emit it a second time, and the app
                    // would take the first one for the whole history.
                    painted = true;
                    output.write_all(REPLAY_END_MARKER)?;
                    write_offset(&mut output, &total)?;
                    output.flush()?;
                }
                (FRAME_RESUME_DONE, total) => {
                    painted = true;
                    output.write_all(RESUME_END_MARKER)?;
                    write_offset(&mut output, &total)?;
                    output.flush()?;
                }
                (FRAME_CONTROL_STATE, payload) => {
                    if let Some(marker) = control_marker(&payload) {
                        output.write_all(&marker)?;
                        output.flush()?;
                    }
                }
                (FRAME_EXIT, _) => return Ok(Attachment::Finished),
                (FRAME_ERROR, message) => {
                    if tolerated_legacy_errors > 0
                        && message.as_slice() == b"invalid protocol frame"
                    {
                        tolerated_legacy_errors -= 1;
                        continue;
                    }
                    if replay_requested && !painted {
                        // Nothing has been drawn yet, so the caller can still
                        // start over without a replay.
                        return Ok(Attachment::ReplayRejected);
                    }
                    return Err(io::Error::other(
                        String::from_utf8_lossy(&message).into_owned(),
                    ));
                }
                _ => {}
            }
        }
    }
}

/// The next frame of the master, on a socket that has something to say -
/// a hang-up included, which may still have frames waiting before it.
///
/// A session that ends says so with [`FRAME_EXIT`]. A socket closed without
/// one means the master let this client alone go, for falling too far behind,
/// and the session runs on: an error, so that whoever attached comes back
/// instead of taking the session for finished.
fn frame_from_master(stream: &mut UnixStream) -> io::Result<(u8, Vec<u8>)> {
    read_frame(stream).map_err(|error| match error.kind() {
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset => io::Error::new(
            error.kind(),
            "the connection to the session was closed, it may still be running",
        ),
        _ => error,
    })
}

/// What losing the master comes down to. One that ends after a flood of
/// output can be gone before [`FRAME_EXIT`] gets through to a slow client;
/// it removes its directory first, so with that gone the session is over.
/// The directory is known by its inode, since a rename moves it.
fn let_go(sessions: &Path, directory: Option<u64>, error: io::Error) -> io::Result<Attachment> {
    let Some(directory) = directory else {
        return Err(error);
    };
    let left = fs::read_dir(sessions)?
        .flatten()
        .any(|entry| entry.ino() == directory);
    if left {
        Err(error)
    } else {
        Ok(Attachment::Finished)
    }
}

fn terminal_size(fd: RawFd) -> libc::winsize {
    let mut size = libc::winsize {
        ws_row: 24,
        ws_col: 80,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe {
        libc::ioctl(fd, libc::TIOCGWINSZ as _, &mut size);
    }
    if size.ws_col == 0 {
        size.ws_col = 80;
    }
    if size.ws_row == 0 {
        size.ws_row = 24;
    }
    size
}

struct RawModeGuard {
    fd: RawFd,
    original: Option<libc::termios>,
}

impl RawModeGuard {
    fn enable(fd: RawFd) -> io::Result<Self> {
        if unsafe { libc::isatty(fd) } != 1 {
            return Ok(Self { fd, original: None });
        }
        let mut original = unsafe { std::mem::zeroed::<libc::termios>() };
        if unsafe { libc::tcgetattr(fd, &mut original) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut raw = original;
        unsafe {
            libc::cfmakeraw(&mut raw);
        }
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd,
            original: Some(original),
        })
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        if let Some(original) = &self.original {
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSANOW, original);
            }
        }
    }
}

extern "C" fn handle_winch(_: libc::c_int) {
    RESIZE_PENDING.store(true, Ordering::SeqCst);
}

fn install_attach_signal_handlers() -> io::Result<()> {
    let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
    action.sa_sigaction = handle_winch as *const () as usize;
    action.sa_flags = 0;
    unsafe {
        libc::sigemptyset(&mut action.sa_mask);
        if libc::sigaction(libc::SIGWINCH, &action, std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    Ok(())
}

static MASTER_TERM_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_master_sigterm(_: libc::c_int) {
    MASTER_TERM_REQUESTED.store(true, Ordering::SeqCst);
}

fn install_master_sigterm_handler() -> io::Result<()> {
    let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
    action.sa_sigaction = handle_master_sigterm as *const () as usize;
    action.sa_flags = 0;
    unsafe {
        libc::sigemptyset(&mut action.sa_mask);
        if libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn spawn_persistence_thread(state: Arc<MasterState>) {
    thread::spawn(move || {
        let mut last_cwd: Option<PathBuf> = None;
        let mut tick: u32 = 0;
        loop {
            if MASTER_TERM_REQUESTED.load(Ordering::SeqCst) {
                state.flush_restore_state(&mut last_cwd, true);
                let name = state.name.lock().expect("name mutex poisoned").clone();
                crate::presence::report_stopping(&name, state.created_at);
                unsafe {
                    libc::_exit(0);
                }
            }
            if state.exiting.load(Ordering::SeqCst) {
                return;
            }
            thread::sleep(CWD_POLL_INTERVAL);
            tick += 1;
            state.watch_command();
            state.upgrade_if_installed();
            // The first tick flushes too: a session that dies before the
            // first full interval - a power cut minutes in is rare, seconds
            // in is not - would otherwise have no scrollback on disk at all.
            state.flush_restore_state(
                &mut last_cwd,
                tick == 1 || tick.is_multiple_of(SCROLLBACK_FLUSH_EVERY_TICKS),
            );
        }
    });
}

const HANDOVER_FILE: &str = "handover";
const HANDOVER_SCREEN_FILE: &str = "handover.screen";
const HANDOVER_OUTPUT_FILE: &str = "handover.output";

/// What a master passes on to the binary it execs, besides the screen and
/// the output log, which go in files of their own.
#[derive(Debug, PartialEq)]
struct Handover {
    name: String,
    created_at: u64,
    shell_pid: libc::pid_t,
    epoch: u64,
    total: u64,
    restored: bool,
}

impl Handover {
    fn encode(&self) -> String {
        format!(
            "format={}\nname={}\ncreated_at={}\nshell_pid={}\nepoch={}\ntotal={}\nrestored={}\n",
            crate::RESUME_FORMAT,
            self.name,
            self.created_at,
            self.shell_pid,
            self.epoch,
            self.total,
            u8::from(self.restored)
        )
    }

    fn decode(text: &str) -> Option<Self> {
        let field = |key: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
        };
        if field("format")?.parse::<u32>().ok()? != crate::RESUME_FORMAT {
            return None;
        }
        Some(Self {
            name: field("name")?.to_owned(),
            created_at: field("created_at")?.parse().ok()?,
            shell_pid: field("shell_pid")?.parse().ok()?,
            epoch: field("epoch")?.parse().ok()?,
            total: field("total")?.parse().ok()?,
            restored: field("restored")? == "1",
        })
    }
}

fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(data)?;
    file.sync_all()
}

fn set_cloexec(fd: RawFd, on: bool) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            let flags = if on {
                flags | libc::FD_CLOEXEC
            } else {
                flags & !libc::FD_CLOEXEC
            };
            libc::fcntl(fd, libc::F_SETFD, flags);
        }
    }
}

/// Whether the binary at [path] is a later version than this one and can
/// take a running session over.
fn can_take_over(path: &Path) -> bool {
    let run = |arg: &str| {
        process::Command::new(path)
            .arg(arg)
            .stdin(process::Stdio::null())
            .stderr(process::Stdio::null())
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
    };
    let Some(version) = run("version") else {
        return false;
    };
    let Some(version) = version.split_whitespace().nth(1) else {
        return false;
    };
    crate::newer_version(version, env!("CARGO_PKG_VERSION"))
        && run("__resume-capable").as_deref() == Some(&crate::RESUME_FORMAT.to_string())
}

/// What to go on when the handover cannot be read - removed, cut short by
/// a full disk, from a format this binary does not know. The terminal and
/// the shell are still here, which is what matters: the shell is the
/// session leader of the terminal, so it is found from the terminal
/// itself, and the session carries on with only its scrollback lost.
fn lost_handover(name: &str, pty_fd: RawFd, directory: &Path) -> Handover {
    let shell_pid = unsafe { libc::tcgetsid(pty_fd) };
    let created_at = fs::read_to_string(directory.join("created_at"))
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
        });
    Handover {
        name: name.to_owned(),
        created_at,
        shell_pid,
        epoch: 0,
        total: 0,
        restored: false,
    }
}

/// The other half of [`MasterState::exec_into`]: the master as the newer
/// binary, picking up the session from the handover. `args` are the
/// session's name and the fds of its terminal and control socket.
///
/// It never gives up on the session once it has the terminal: exiting here
/// would close the terminal and hang up the shell and everything running
/// in it. A handover it cannot read costs the scrollback, nothing more.
pub(crate) fn resume_master(args: Vec<String>) -> io::Result<()> {
    let [name, pty_fd, listener_fd] = args.as_slice() else {
        return Err(invalid_input(
            "usage: __master-resume <name> <pty> <listener>",
        ));
    };
    let pty_fd: RawFd = pty_fd.parse().map_err(|_| invalid_input("bad pty fd"))?;
    let listener_fd: RawFd = listener_fd
        .parse()
        .map_err(|_| invalid_input("bad listener fd"))?;
    set_cloexec(pty_fd, true);
    set_cloexec(listener_fd, true);
    unsafe {
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    let _ = install_master_sigterm_handler();

    let directory = session_dir(name)?;
    let handover = fs::read_to_string(directory.join(HANDOVER_FILE))
        .ok()
        .and_then(|text| Handover::decode(&text));
    let screen = fs::read(directory.join(HANDOVER_SCREEN_FILE)).unwrap_or_default();
    let output = fs::read(directory.join(HANDOVER_OUTPUT_FILE)).unwrap_or_default();
    for file in [HANDOVER_FILE, HANDOVER_SCREEN_FILE, HANDOVER_OUTPUT_FILE] {
        let _ = fs::remove_file(directory.join(file));
    }

    let reader = unsafe { File::from_raw_fd(pty_fd) };
    let writer = reader.try_clone()?;
    let listener = unsafe { UnixListener::from_raw_fd(listener_fd) };
    let mut size = unsafe { std::mem::zeroed::<libc::winsize>() };
    unsafe {
        libc::ioctl(pty_fd, libc::TIOCGWINSZ as _, &mut size);
    }
    let handover = handover.unwrap_or_else(|| lost_handover(name, pty_fd, &directory));
    let output_log = if handover.total > 0 || !output.is_empty() {
        crate::OutputLog::from_parts(
            handover.epoch,
            handover.total,
            &output,
            crate::OUTPUT_LOG_BYTES,
        )
    } else {
        crate::OutputLog::new(crate::OUTPUT_LOG_BYTES)
    };
    let history = History::resumed(
        size.ws_row,
        size.ws_col,
        &screen,
        output_log,
        handover.restored,
    );
    let state = Arc::new(MasterState {
        name: Mutex::new(handover.name),
        directory: Mutex::new(directory),
        created_at: handover.created_at,
        shell_pid: handover.shell_pid,
        pty: Mutex::new(writer),
        clients: Mutex::new(HashMap::new()),
        away: Mutex::new(HashSet::new()),
        devices: Mutex::new(HashMap::new()),
        activity: Mutex::new(None),
        front: Mutex::default(),
        renamed: Mutex::default(),
        went_quiet: Mutex::new(None),
        history: Mutex::new(history),
        notifications: Mutex::new(crate::relay::NotificationScanner::default()),
        relay: Mutex::new(crate::relay::Relay::default()),
        commands: Mutex::new(crate::relay::CommandWatch::default()),
        quiet: Mutex::new(crate::relay::QuietWatch::default()),
        status: Mutex::new(crate::status::ProgramStatus::default()),
        agent_baseline: Mutex::new(None),
        last_line: Mutex::new(crate::relay::LastLines::default()),
        program_writes: AtomicU64::new(0),
        quiet_announced: Mutex::new(crate::relay::QuietAnnounced::default()),
        watchers: Mutex::new(crate::relay::Watchers::default()),
        viewers: Mutex::new(Viewers::default()),
        shell_killed: AtomicBool::new(false),
        exiting: AtomicBool::new(false),
        listener_fd,
        binary: Binary::current(),
        upgrade_considered: Mutex::new(None),
    });
    crate::remember_shell(
        &state.directory.lock().expect("directory mutex poisoned"),
        state.shell_pid as u32,
    );
    spawn_persistence_thread(Arc::clone(&state));
    crate::presence::start_heartbeat();
    run_master(listener, reader, state);
}

fn close_fd(fd: RawFd) {
    if fd >= 0 {
        unsafe {
            libc::close(fd);
        }
    }
}

#[cfg(test)]
mod tests {
    fn argv(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_owned).collect()
    }

    #[test]
    fn a_client_let_go_is_not_a_session_that_ended() {
        let (mut client, mut master) = UnixStream::pair().unwrap();
        send_frame(&mut master, FRAME_OUTPUT, b"last words").unwrap();
        send_frame(&mut master, FRAME_EXIT, &[]).unwrap();
        drop(master);
        assert_eq!(
            frame_from_master(&mut client).unwrap(),
            (FRAME_OUTPUT, b"last words".to_vec())
        );
        assert_eq!(frame_from_master(&mut client).unwrap().0, FRAME_EXIT);

        let (mut client, mut master) = UnixStream::pair().unwrap();
        send_frame(&mut master, FRAME_OUTPUT, b"flood").unwrap();
        master.shutdown(std::net::Shutdown::Both).unwrap();
        assert_eq!(frame_from_master(&mut client).unwrap().0, FRAME_OUTPUT);
        assert!(frame_from_master(&mut client).is_err());
    }

    #[test]
    fn a_master_that_is_gone_ended_its_session() {
        let sessions = std::env::temp_dir().join(format!("tp-let-go-{}", std::process::id()));
        let session = sessions.join("work");
        fs::create_dir_all(&session).unwrap();
        let inode = fs::metadata(&session).unwrap().ino();
        let lost = || io::Error::from(io::ErrorKind::ConnectionReset);

        assert!(let_go(&sessions, Some(inode), lost()).is_err());
        fs::rename(&session, sessions.join("renamed")).unwrap();
        assert!(let_go(&sessions, Some(inode), lost()).is_err());
        assert!(let_go(&sessions, None, lost()).is_err());

        fs::remove_dir_all(sessions.join("renamed")).unwrap();
        assert!(matches!(
            let_go(&sessions, Some(inode), lost()),
            Ok(Attachment::Finished)
        ));
        fs::remove_dir_all(&sessions).unwrap();
    }

    #[test]
    fn a_tmux_client_is_asked_about_on_its_own_server() {
        for (line, server) in [
            ("tmux", Some("")),
            ("/usr/bin/tmux attach -t main", Some("")),
            ("tmux -L work new -s a", Some("-L work")),
            ("tmux -2u -S/tmp/s -f conf attach", Some("-S /tmp/s")),
            ("tmux -2Lwork attach -L no", Some("-L work")),
            ("tmuxinator start", None),
            ("vim tmux", None),
        ] {
            assert_eq!(
                tmux_server(&argv(line)).map(|server| server.join(" ")),
                server.map(str::to_owned),
                "{line}"
            );
        }
        assert_eq!(tmux_server(&[]), None);
    }

    #[test]
    fn a_tmux_client_shows_its_own_pane() {
        let clients = "12 100\n7 200\n";
        assert_eq!(tmux_pane(clients, 7), Some(200));
        assert_eq!(tmux_pane(clients, 1), None);
        assert_eq!(tmux_pane("7 \n", 7), None);
    }

    #[test]
    fn a_command_that_hangs_is_ended() {
        let quick = Duration::from_millis(50);
        let mut echo = std::process::Command::new("echo");
        assert_eq!(
            answer_within(echo.arg("hi"), Duration::from_secs(5)).as_deref(),
            Some("hi\n")
        );
        let begun = std::time::Instant::now();
        let mut sleep = std::process::Command::new("sleep");
        assert_eq!(answer_within(sleep.arg("5"), quick), None);
        assert!(begun.elapsed() < Duration::from_secs(2));
        assert_eq!(
            answer_within(
                &mut std::process::Command::new("false"),
                Duration::from_secs(5)
            ),
            None
        );
    }

    #[test]
    fn macos_process_arguments_are_read_past_the_path_and_padding() {
        let mut buffer = 3_i32.to_ne_bytes().to_vec();
        buffer.extend(b"/usr/bin/sudo\0\0\0\0sudo\0dnf\0update\0HOME=/Users/a\0");
        assert_eq!(
            super::procargs_argv(&buffer),
            Some(vec![
                "sudo".to_owned(),
                "dnf".to_owned(),
                "update".to_owned()
            ])
        );
        let mut short = 5_i32.to_ne_bytes().to_vec();
        short.extend(b"/bin/x\0x\0");
        assert_eq!(super::procargs_argv(&short), None);
        assert_eq!(super::procargs_argv(b"\x01"), None);
    }

    use super::*;

    /// Held by tests that fork and by those a forked child would upset: a
    /// fork copies every open fd, a socket another test just bound
    /// included, and that socket then reads as alive.
    static FORK_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn a_lost_handover_still_finds_the_shell_from_the_terminal() {
        let _fork = FORK_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let size = unsafe { std::mem::zeroed::<libc::winsize>() };
        let mut master_fd = -1;
        let mut slave_fd = -1;
        assert_eq!(
            unsafe { call_openpty(&mut master_fd, &mut slave_fd, &size) },
            0
        );
        let child = unsafe { libc::fork() };
        if child == 0 {
            unsafe {
                for fd in 3..1024 {
                    if fd != slave_fd {
                        libc::close(fd);
                    }
                }
                libc::setsid();
                libc::ioctl(slave_fd, libc::TIOCSCTTY as _, 0);
                libc::sleep(5);
                libc::_exit(0);
            }
        }
        thread::sleep(Duration::from_millis(200));
        let directory = env::temp_dir().join(format!("termphin-lost-{}", process::id()));
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("created_at"), "1794600000").unwrap();

        let handover = lost_handover("t1", master_fd, &directory);

        assert_eq!(handover.shell_pid, child);
        assert_eq!(handover.created_at, 1_794_600_000);
        assert_eq!(handover.name, "t1");
        unsafe {
            libc::kill(child, libc::SIGKILL);
            libc::waitpid(child, std::ptr::null_mut(), 0);
        }
        close_fd(master_fd);
        close_fd(slave_fd);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn a_handover_reads_back_as_written() {
        let handover = Handover {
            name: "termphin_6d79be".to_owned(),
            created_at: 1_794_600_000,
            shell_pid: 4242,
            epoch: u64::MAX - 7,
            total: 123_456,
            restored: true,
        };
        assert_eq!(Handover::decode(&handover.encode()), Some(handover));
    }

    #[test]
    fn a_handover_in_another_format_is_refused() {
        let text = "format=999\nname=x\ncreated_at=1\nshell_pid=2\nepoch=3\ntotal=4\nrestored=0\n";
        assert_eq!(Handover::decode(text), None);
        assert_eq!(Handover::decode("name=x\n"), None);
    }

    struct TempDir(PathBuf);

    impl TempDir {
        /// Under `/tmp` rather than [`env::temp_dir`], and named as briefly as
        /// it can be: a socket path has to fit `SUN_LEN`, which is 104 bytes
        /// on macOS, and `TMPDIR` there is a long per-user path that leaves
        /// almost nothing for the rest.
        fn new(label: &str) -> Self {
            let path = PathBuf::from("/tmp").join(format!(
                "tphn-{label}-{}-{}",
                process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .subsec_nanos()
            ));
            fs::create_dir_all(&path).expect("temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_socket_nobody_is_listening_on_reads_as_absent() {
        let _fork = FORK_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let dir = TempDir::new("absent");
        assert!(matches!(
            probe_socket(&dir.0.join("control.sock")),
            Probe::Absent
        ));

        let path = dir.0.join("stale.sock");
        drop(UnixListener::bind(&path).expect("bind"));
        assert!(path.exists());
        assert!(matches!(probe_socket(&path), Probe::Absent));
    }

    #[test]
    fn a_live_master_is_never_mistaken_for_leftovers() {
        let dir = TempDir::new("listening");
        let path = dir.0.join("control.sock");
        let _listener = UnixListener::bind(&path).expect("bind");

        assert!(matches!(probe_socket(&path), Probe::Listening(_)));
    }

    #[test]
    fn a_connection_that_could_not_be_made_is_not_evidence_of_absence() {
        // Stands in for what a test cannot provoke - no descriptors left,
        // permission denied - which land in the same branch.
        let overlong = PathBuf::from("/tmp").join("x".repeat(200));

        assert!(matches!(probe_socket(&overlong), Probe::Unknown(_)));
    }

    #[test]
    fn readiness_gives_up_instead_of_waiting_forever() {
        let pipe_fds = cloexec_pipe().expect("pipe");
        let start = Instant::now();

        assert!(!read_ready_within(pipe_fds[0], 150));
        // Waited rather than returned straight away, and still gave up.
        assert!(start.elapsed() >= Duration::from_millis(100));
        assert!(start.elapsed() < Duration::from_secs(5));
        close_fd(pipe_fds[0]);
        close_fd(pipe_fds[1]);
    }

    #[test]
    fn readiness_reports_the_byte_the_master_wrote() {
        let pipe_fds = cloexec_pipe().expect("pipe");
        write_ready(pipe_fds[1], true);

        assert!(read_ready_within(pipe_fds[0], 5_000));
        close_fd(pipe_fds[0]);
    }

    #[test]
    fn a_master_that_dies_without_answering_fails_at_once() {
        let pipe_fds = cloexec_pipe().expect("pipe");
        close_fd(pipe_fds[1]);
        let start = Instant::now();

        assert!(!read_ready_within(pipe_fds[0], 5_000));
        assert!(start.elapsed() < Duration::from_secs(1));
        close_fd(pipe_fds[0]);
    }
}
