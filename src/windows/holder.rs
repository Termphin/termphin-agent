//! The half of a Windows session that has the pseudo console and the shell,
//! and the connection between it and the front, which is the other half. See
//! [`crate::holding`] for why there are two.
//!
//! A holder runs for as long as its shell does, so one started today talks
//! to agents released long after. What goes over its pipe can only be added
//! to: a holder ignores a frame it does not know, and says its
//! [`HOLDER_VERSION`] so a front knows what it can ask for.

use std::collections::HashMap;
use std::sync::MutexGuard;

use windows_sys::Win32::System::Pipes::DisconnectNamedPipe;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, QueryFullProcessImageNameW};

use super::*;
use crate::holding::{Fronts, Restart, Step};

const HOLDER_VERSION: u32 = 1;

/// The most input sent in one frame.
const INPUT_CHUNK: usize = 64 * 1024;

/// The most output sent in one frame, and what the console may write ahead.
/// Big enough that passing it on costs nothing next to drawing it.
const OUTPUT_CHUNK: usize = 64 * 1024;

/// How long a connection may take to say it is a front.
const HELLO_PATIENCE_MS: u32 = 10_000;

/// How long a front may take to leave once it was told the shell has ended.
const FAREWELL_PATIENCE: Duration = Duration::from_secs(10);

/// How often the holder looks for a front that is gone or late.
const WATCH_INTERVAL: Duration = Duration::from_millis(500);

const TO_HOLDER_HELLO: u8 = 1;
const TO_HOLDER_INPUT: u8 = 2;
const TO_HOLDER_RESIZE: u8 = 3;
const TO_HOLDER_KILL: u8 = 4;
const TO_HOLDER_PAUSE: u8 = 5;
const TO_HOLDER_YIELD: u8 = 6;
const TO_HOLDER_DECLINE: u8 = 7;
const TO_HOLDER_ACCEPTED: u8 = 8;
const TO_HOLDER_NAME: u8 = 9;

const TO_FRONT_YOURS: u8 = 64;
const TO_FRONT_OUTPUT: u8 = 65;
const TO_FRONT_SUCCESSOR: u8 = 66;
const TO_FRONT_PAUSED: u8 = 67;
const TO_FRONT_GONE: u8 = 68;
const TO_FRONT_RESUME: u8 = 69;
const TO_FRONT_EXIT: u8 = 70;

/// One end of the pipe between a holder and a front. Frames go out whole,
/// whichever thread sends them.
struct Wire {
    pipe: AsyncPipe,
    sending: Mutex<()>,
}

impl Wire {
    fn new(pipe: AsyncPipe) -> Self {
        Self {
            pipe,
            sending: Mutex::new(()),
        }
    }

    fn send(&self, kind: u8, payload: &[u8]) -> io::Result<()> {
        let _whole = self.sending.lock().expect("sending mutex poisoned");
        let mut frame = Vec::with_capacity(5 + payload.len());
        send_frame(&mut frame, kind, payload)?;
        (&self.pipe).write_all(&frame)
    }

    fn receive(&self, timeout_ms: Option<u32>) -> io::Result<(u8, Vec<u8>)> {
        read_frame_timeout(&self.pipe, timeout_ms)
    }
}

/// What a holder tells a front it gives the session to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Held {
    /// The session's name now, which a rename may have changed since the
    /// front was started.
    pub(super) name: String,
    pub(super) shell_pid: u32,
    pub(super) size: TermSize,
}

impl Held {
    fn encode(&self) -> Vec<u8> {
        let mut payload = HOLDER_VERSION.to_be_bytes().to_vec();
        payload.extend(self.shell_pid.to_be_bytes());
        payload.extend(encode_size(self.size));
        payload.extend((self.name.len() as u32).to_be_bytes());
        payload.extend(self.name.as_bytes());
        payload
    }

    fn decode(payload: &[u8]) -> io::Result<Self> {
        let too_little = || invalid_input("the holder said too little");
        let known = payload.get(..20).ok_or_else(too_little)?;
        let number =
            |at: usize| u32::from_be_bytes(known[at..at + 4].try_into().expect("four bytes"));
        let name = payload[20..]
            .get(..number(16) as usize)
            .and_then(|name| std::str::from_utf8(name).ok())
            .ok_or_else(too_little)?;
        validate_name(name)?;
        Ok(Self {
            name: name.to_owned(),
            shell_pid: number(4),
            size: decode_size(&known[8..16])?,
        })
    }
}

/// What a holder sends the front it answers to.
pub(super) enum FromHolder {
    Output(Vec<u8>),
    /// A newer front wants the session: [`HolderLink::pause`] or
    /// [`HolderLink::decline`].
    Successor,
    /// All the output so far has been sent, and none follows until the
    /// session has a front again.
    Paused,
    /// The newer front has the session.
    Gone,
    /// The newer front did not make it.
    Resume,
    Exit,
}

/// A front's connection to the holder of its session.
pub(super) struct HolderLink {
    wire: Wire,
    /// The holder's pipe, for the newer front that takes over one day.
    pub(super) pipe: String,
}

impl HolderLink {
    /// Asks the holder at [pipe] for its session and waits until it is given,
    /// for [patience] and as long again as a front in use may take to let go.
    pub(super) fn take(pipe: &str, patience: Duration) -> io::Result<(Self, Held)> {
        let until = Instant::now() + patience;
        let connection = loop {
            match open_pipe(pipe) {
                Ok(connection) => break connection,
                Err(error) if Instant::now() >= until => return Err(error),
                Err(_) => thread::sleep(Duration::from_millis(10)),
            }
        };
        let link = Self {
            wire: Wire::new(connection),
            pipe: pipe.to_owned(),
        };
        link.wire
            .send(TO_HOLDER_HELLO, &HOLDER_VERSION.to_be_bytes())?;
        let wait = crate::holding::HANDOVER_PATIENCE.as_millis() as u32;
        loop {
            let (kind, payload) = link.wire.receive(Some(wait))?;
            if kind == TO_FRONT_YOURS {
                return Ok((link, Held::decode(&payload)?));
            }
        }
    }

    /// Tells the holder this front runs the session.
    pub(super) fn accepted(&self) -> io::Result<()> {
        self.wire.send(TO_HOLDER_ACCEPTED, &[])
    }

    pub(super) fn input(&self, data: &[u8]) -> io::Result<()> {
        for chunk in data.chunks(INPUT_CHUNK) {
            self.wire.send(TO_HOLDER_INPUT, chunk)?;
        }
        Ok(())
    }

    pub(super) fn resize(&self, size: TermSize) -> io::Result<()> {
        self.wire.send(TO_HOLDER_RESIZE, &encode_size(size))
    }

    pub(super) fn renamed(&self, name: &str) -> io::Result<()> {
        self.wire.send(TO_HOLDER_NAME, name.as_bytes())
    }

    pub(super) fn kill(&self) -> io::Result<()> {
        self.wire.send(TO_HOLDER_KILL, &[])
    }

    pub(super) fn pause(&self) -> io::Result<()> {
        self.wire.send(TO_HOLDER_PAUSE, &[])
    }

    pub(super) fn hand_over(&self) -> io::Result<()> {
        self.wire.send(TO_HOLDER_YIELD, &[])
    }

    pub(super) fn decline(&self) -> io::Result<()> {
        self.wire.send(TO_HOLDER_DECLINE, &[])
    }

    pub(super) fn next(&self) -> io::Result<FromHolder> {
        loop {
            let (kind, payload) = self.wire.receive(None)?;
            return Ok(match kind {
                TO_FRONT_OUTPUT => FromHolder::Output(payload),
                TO_FRONT_SUCCESSOR => FromHolder::Successor,
                TO_FRONT_PAUSED => FromHolder::Paused,
                TO_FRONT_GONE => FromHolder::Gone,
                TO_FRONT_RESUME => FromHolder::Resume,
                TO_FRONT_EXIT => FromHolder::Exit,
                _ => continue,
            });
        }
    }
}

/// A pipe name for a new holder, which nobody can have guessed and taken.
pub(super) fn new_pipe() -> String {
    format!(
        r"\\.\pipe\termphin-holder-{}-{}",
        username(),
        crate::random_id()
    )
}

/// In a session's directory: the pipe of its holder.
const HOLDER_FILE: &str = "holder";

pub(super) fn remember(directory: &Path, pipe: &str) -> io::Result<()> {
    std::fs::write(directory.join(HOLDER_FILE), pipe)
}

/// Whether the holder of the session in [directory] runs, and with it the
/// session. Its pipe is there for as long, and is not connected to for this.
pub(super) fn is_running(directory: &Path) -> bool {
    let Ok(pipe) = std::fs::read_to_string(directory.join(HOLDER_FILE)) else {
        return false;
    };
    let there = unsafe { WaitNamedPipeW(to_wide(&pipe).as_ptr(), 1) };
    win_bool(there) || unsafe { GetLastError() } != ERROR_FILE_NOT_FOUND
}

/// Starts the holder of session [name], detached from this process.
pub(super) fn start(name: &str, pipe: &str, size: TermSize) -> io::Result<()> {
    let program = env::current_exe()?;
    spawn_detached(&format!(
        "{} __holder {name} {} {} {}",
        quote_arg(&program.to_string_lossy()),
        quote_arg(pipe),
        size.cols,
        size.rows
    ))
}

/// Starts [program] as the front that takes session [name] over from the one
/// running it, or picks it up when there is none.
pub(super) fn start_front(program: &Path, name: &str, pipe: &str) -> io::Result<()> {
    spawn_detached(&format!(
        "{} __master-resume {name} {}",
        quote_arg(&program.to_string_lossy()),
        quote_arg(pipe)
    ))
}

/// Where the binary this process runs is now: an update renames it, and the
/// path the process was started with names the new one.
fn own_binary() -> Option<PathBuf> {
    let mut path = vec![0_u16; 32_768];
    let mut length = path.len() as u32;
    let found = unsafe {
        QueryFullProcessImageNameW(GetCurrentProcess(), 0, path.as_mut_ptr(), &mut length)
    };
    win_bool(found).then(|| PathBuf::from(String::from_utf16_lossy(&path[..length as usize])))
}

/// The connected fronts, and the one output is being written to.
struct Connections {
    fronts: Fronts,
    wires: HashMap<u64, Arc<Wire>>,
    /// Output is on its way to the front, outside this lock.
    writing: bool,
    /// The front asked for the output to stop, so no more of it is sent once
    /// what is on its way has got there.
    pausing: bool,
}

struct Holder {
    connections: Mutex<Connections>,
    changed: Condvar,
    shell: ChildProcess,
    shell_pid: u32,
    console: Mutex<Option<PseudoConsole>>,
    input: Mutex<SyncPipe>,
    size: Mutex<TermSize>,
    name: Mutex<String>,
    pipe: String,
    program: PathBuf,
    /// The shell has ended or was told to.
    ending: AtomicBool,
    /// No front could be started, and the session ends for that alone.
    given_up: AtomicBool,
}

impl Holder {
    fn connections(&self) -> MutexGuard<'_, Connections> {
        self.connections.lock().expect("connections mutex poisoned")
    }

    /// Carries out [steps] while [connections] is locked, so output cannot
    /// get ahead of them.
    fn carry_out(&self, connections: &mut Connections, steps: Vec<Step>) {
        for step in steps {
            let (id, kind) = match step {
                Step::Yours(id) => (id, TO_FRONT_YOURS),
                Step::Successor(id) => (id, TO_FRONT_SUCCESSOR),
                Step::Paused(id) => (id, TO_FRONT_PAUSED),
                Step::Gone(id) => (id, TO_FRONT_GONE),
                Step::Resume(id) => (id, TO_FRONT_RESUME),
                Step::Refuse(id) => {
                    if let Some(wire) = connections.wires.get(&id) {
                        unsafe { DisconnectNamedPipe(wire.pipe.raw_handle()) };
                    }
                    continue;
                }
            };
            let Some(wire) = connections.wires.get(&id) else {
                continue;
            };
            let payload = if kind == TO_FRONT_YOURS {
                Held {
                    name: self.name.lock().expect("name mutex poisoned").clone(),
                    shell_pid: self.shell_pid,
                    size: *self.size.lock().expect("size mutex poisoned"),
                }
                .encode()
            } else {
                Vec::new()
            };
            let _ = wire.send(kind, &payload);
        }
        self.changed.notify_all();
    }

    /// Serves one connection until it ends.
    fn serve(&self, id: u64, wire: Arc<Wire>) {
        if !matches!(
            wire.receive(Some(HELLO_PATIENCE_MS)),
            Ok((TO_HOLDER_HELLO, _))
        ) {
            return;
        }
        {
            let mut connections = self.connections();
            connections.wires.insert(id, Arc::clone(&wire));
            let steps = connections.fronts.arrived(id, Instant::now());
            self.carry_out(&mut connections, steps);
        }
        while let Ok((kind, payload)) = wire.receive(None) {
            self.obey(id, kind, &payload);
        }
        let mut connections = self.connections();
        connections.wires.remove(&id);
        let steps = connections.fronts.left(id, Instant::now());
        self.carry_out(&mut connections, steps);
    }

    fn obey(&self, id: u64, kind: u8, payload: &[u8]) {
        let mut connections = self.connections();
        let steps = match kind {
            TO_HOLDER_PAUSE => {
                connections.pausing = true;
                while connections.writing {
                    connections = self
                        .changed
                        .wait(connections)
                        .expect("connections mutex poisoned");
                }
                connections.pausing = false;
                connections.fronts.paused(id)
            }
            TO_HOLDER_YIELD => connections.fronts.yielded(id),
            TO_HOLDER_DECLINE => connections.fronts.declined(id),
            TO_HOLDER_ACCEPTED => connections.fronts.accepted(id, Instant::now()),
            _ => {
                let from_front = connections.fronts.front() == Some(id);
                drop(connections);
                if from_front {
                    self.obey_front(kind, payload);
                }
                return;
            }
        };
        self.carry_out(&mut connections, steps);
    }

    fn obey_front(&self, kind: u8, payload: &[u8]) {
        match kind {
            TO_HOLDER_INPUT => {
                let _ = self
                    .input
                    .lock()
                    .expect("input mutex poisoned")
                    .write_all(payload);
            }
            TO_HOLDER_RESIZE => {
                if let Ok(size) = decode_size(payload) {
                    self.resize(size);
                }
            }
            TO_HOLDER_NAME => {
                if let Ok(name) = std::str::from_utf8(payload)
                    && validate_name(name).is_ok()
                {
                    *self.name.lock().expect("name mutex poisoned") = name.to_owned();
                }
            }
            TO_HOLDER_KILL => self.kill(),
            _ => {}
        }
    }

    fn resize(&self, size: TermSize) {
        let console = self.console.lock().expect("console mutex poisoned");
        let Some(console) = console.as_ref() else {
            return;
        };
        let coord = COORD {
            X: size.cols as i16,
            Y: size.rows as i16,
        };
        if unsafe { ResizePseudoConsole(console.handle, coord) } == 0 {
            *self.size.lock().expect("size mutex poisoned") = size;
        }
    }

    fn kill(&self) {
        self.ending.store(true, Ordering::SeqCst);
        unsafe { TerminateProcess(self.shell.process, 1) };
    }

    /// Closes the pseudo console once the shell has ended. ConPTY holds its
    /// output pipe open until then, so without this an `exit` would leave the
    /// session listed, and its clients attached to nothing, for good. On
    /// older Windows the call waits for the output to be read, so nothing
    /// else may need the console meanwhile.
    fn close_with_the_shell(&self) {
        unsafe { WaitForSingleObject(self.shell.process, INFINITE) };
        self.ending.store(true, Ordering::SeqCst);
        self.changed.notify_all();
        let console = self.console.lock().expect("console mutex poisoned").take();
        drop(console);
    }

    /// Passes [data] on to the front, waiting for one while there is none:
    /// the pipe behind it fills up meanwhile and the shell waits too, so
    /// nothing is lost while the session changes hands. Without a front to
    /// come any more it is dropped, for the console to be able to close.
    fn output(&self, data: &[u8]) {
        let mut connections = self.connections();
        loop {
            let to = connections
                .fronts
                .output_goes_to()
                .filter(|_| !connections.pausing)
                .and_then(|id| Some((id, connections.wires.get(&id).cloned()?)));
            let Some((id, wire)) = to else {
                if self.ending.load(Ordering::SeqCst) && connections.fronts.front().is_none() {
                    return;
                }
                connections = self
                    .changed
                    .wait_timeout(connections, WATCH_INTERVAL)
                    .expect("connections mutex poisoned")
                    .0;
                continue;
            };
            connections.writing = true;
            drop(connections);
            let sent = wire.send(TO_FRONT_OUTPUT, data);
            connections = self.connections();
            connections.writing = false;
            self.changed.notify_all();
            if sent.is_ok() {
                return;
            }
            connections.wires.remove(&id);
            let steps = connections.fronts.left(id, Instant::now());
            self.carry_out(&mut connections, steps);
        }
    }

    /// Tells the front the shell has ended, and waits for it to leave, which
    /// ends the session. With no front there it is ended here, unless the
    /// front is what was missing: what it had written can be restored then.
    fn farewell(&self) {
        if !self.tell_the_front() && !self.given_up.load(Ordering::SeqCst) {
            let name = self.name.lock().expect("name mutex poisoned").clone();
            if let Ok(directory) = session_dir(&name) {
                let _ = std::fs::remove_dir_all(directory);
            }
        }
    }

    /// Whether there was a front to tell.
    fn tell_the_front(&self) -> bool {
        let until = Instant::now() + FAREWELL_PATIENCE;
        let mut told = None;
        let mut connections = self.connections();
        while Instant::now() < until {
            let front = connections.fronts.output_goes_to();
            if connections.fronts.front().is_none() {
                return told.is_some();
            }
            if front.is_some() && front != told {
                told = front;
                if let Some(wire) = front.and_then(|id| connections.wires.get(&id)) {
                    let _ = wire.send(TO_FRONT_EXIT, &[]);
                }
            }
            connections = self
                .changed
                .wait_timeout(connections, WATCH_INTERVAL)
                .expect("connections mutex poisoned")
                .0;
        }
        true
    }

    /// Starts a front again when one is gone without a successor, and cuts
    /// off a successor that takes too long.
    fn watch(&self) {
        loop {
            thread::sleep(WATCH_INTERVAL);
            let now = Instant::now();
            let restart = {
                let mut connections = self.connections();
                let steps = connections.fronts.overdue(now);
                if !steps.is_empty() {
                    self.carry_out(&mut connections, steps);
                }
                if self.ending.load(Ordering::SeqCst) {
                    continue;
                }
                connections.fronts.restart(now)
            };
            let program = match restart {
                Restart::Wait => continue,
                Restart::Start => self.program.clone(),
                Restart::StartOwn => match own_binary() {
                    Some(program) => program,
                    None => continue,
                },
                Restart::GiveUp => {
                    self.given_up.store(true, Ordering::SeqCst);
                    self.kill();
                    continue;
                }
            };
            let name = self.name.lock().expect("name mutex poisoned").clone();
            let _ = start_front(&program, &name, &self.pipe);
        }
    }
}

/// Entry point for `termphin-agent __holder <name> <pipe> <cols> <rows>`.
pub(crate) fn run_as_holder(args: Vec<String>) -> io::Result<()> {
    let [name, pipe, cols, rows] = args.as_slice() else {
        return Err(invalid_input("usage: __holder <name> <pipe> <cols> <rows>"));
    };
    let directory = session_dir(name)?;
    install_master_panic_log(directory.clone());
    hold(name, pipe, cols, rows).map_err(|error| log_master_error(&directory, error))
}

fn hold(name: &str, pipe: &str, cols: &str, rows: &str) -> io::Result<()> {
    let size = TermSize {
        cols: cols
            .parse()
            .map_err(|_| invalid_input("bad column count"))?,
        rows: rows.parse().map_err(|_| invalid_input("bad row count"))?,
    };
    let security = OwnerOnlySecurity::new()?;
    let mut listener = create_pipe_instance(pipe, &security, true)?;
    let (console, input, output, shell) = spawn_conpty_shell(size)?;
    let holder = Arc::new(Holder {
        connections: Mutex::new(Connections {
            fronts: Fronts::new(Instant::now()),
            wires: HashMap::new(),
            writing: false,
            pausing: false,
        }),
        changed: Condvar::new(),
        shell_pid: unsafe { GetProcessId(shell.process) },
        shell,
        console: Mutex::new(Some(console)),
        input: Mutex::new(input),
        size: Mutex::new(size),
        name: Mutex::new(name.to_owned()),
        pipe: pipe.to_owned(),
        program: env::current_exe()?,
        ending: AtomicBool::new(false),
        given_up: AtomicBool::new(false),
    });

    let reader = Arc::clone(&holder);
    thread::spawn(move || {
        let mut buffer = vec![0_u8; OUTPUT_CHUNK];
        while let Ok(count) = output.read(&mut buffer) {
            if count == 0 {
                break;
            }
            reader.output(&buffer[..count]);
        }
        reader.farewell();
        std::process::exit(0)
    });
    let shell_watch = Arc::clone(&holder);
    thread::spawn(move || shell_watch.close_with_the_shell());
    let front_watch = Arc::clone(&holder);
    thread::spawn(move || front_watch.watch());

    let mut id = 0;
    loop {
        if accept(&listener).is_ok() {
            id += 1;
            let wire = Arc::new(Wire::new(listener));
            let serving = Arc::clone(&holder);
            thread::spawn(move || serving.serve(id, wire));
        }
        listener = loop {
            match create_pipe_instance(pipe, &security, false) {
                Ok(next) => break next,
                Err(_) => thread::sleep(WATCH_INTERVAL),
            }
        };
    }
}

pub(super) struct PseudoConsole {
    handle: HPCON,
}

unsafe impl Send for PseudoConsole {}

impl Drop for PseudoConsole {
    fn drop(&mut self) {
        unsafe {
            ClosePseudoConsole(self.handle);
        }
    }
}

pub(super) struct ChildProcess {
    process: HANDLE,
    #[allow(dead_code)]
    thread: HANDLE,
}

unsafe impl Send for ChildProcess {}
unsafe impl Sync for ChildProcess {}

impl Drop for ChildProcess {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.process);
            CloseHandle(self.thread);
        }
    }
}

/// Plain blocking pipe handle, no `OVERLAPPED` - `CreatePipe`'s anonymous
/// pipes (used for ConPTY) have no `FILE_FLAG_OVERLAPPED` equivalent, and an
/// overlapped `ReadFile` against one just blocks forever instead of
/// completing or erroring. Named pipes (the control connections) are opened
/// with `FILE_FLAG_OVERLAPPED` and use [`AsyncPipe`] instead.
struct SyncPipe(HANDLE);

unsafe impl Send for SyncPipe {}

impl SyncPipe {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut read = 0u32;
        let ok = unsafe {
            ReadFile(
                self.0,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut read,
                std::ptr::null_mut(),
            )
        };
        if !win_bool(ok) {
            return Err(last_error());
        }
        Ok(read as usize)
    }

    fn write_all(&self, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let mut written = 0u32;
            let ok = unsafe {
                WriteFile(
                    self.0,
                    buf.as_ptr(),
                    buf.len() as u32,
                    &mut written,
                    std::ptr::null_mut(),
                )
            };
            if !win_bool(ok) {
                return Err(last_error());
            }
            if written == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "wrote zero bytes"));
            }
            buf = &buf[written as usize..];
        }
        Ok(())
    }
}

impl Drop for SyncPipe {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn create_pipe_pair() -> io::Result<(HANDLE, HANDLE)> {
    let mut read: HANDLE = std::ptr::null_mut();
    let mut write: HANDLE = std::ptr::null_mut();
    let ok = unsafe {
        windows_sys::Win32::System::Pipes::CreatePipe(
            &mut read,
            &mut write,
            std::ptr::null(),
            OUTPUT_CHUNK as u32,
        )
    };
    if !win_bool(ok) {
        return Err(last_error());
    }
    Ok((read, write))
}

/// The hook rides in on the command line, not the shell's input: typed, the
/// shell echoes it, and hiding that took a `Clear-Host` that wiped scrollback.
fn shell_command_line() -> String {
    if let Ok(custom) = env::var("TERMPHIN_SHELL") {
        return custom;
    }
    format!(
        "powershell.exe -NoLogo -NoExit -EncodedCommand {}",
        base64_utf16le(CWD_PROMPT_HOOK)
    )
}

/// Returns the pseudo console, the write end of its input pipe, the read end
/// of its output pipe, and the shell process attached to it.
fn spawn_conpty_shell(
    size: TermSize,
) -> io::Result<(PseudoConsole, SyncPipe, SyncPipe, ChildProcess)> {
    let (pty_in_read, pty_in_write) = create_pipe_pair()?;
    let (pty_out_read, pty_out_write) = create_pipe_pair()?;

    let coord = COORD {
        X: size.cols as i16,
        Y: size.rows as i16,
    };
    let mut hpc: HPCON = 0;
    let result = unsafe { CreatePseudoConsole(coord, pty_in_read, pty_out_write, 0, &mut hpc) };
    // The pseudo console owns these two ends now; only the other two (which
    // we keep using) are still ours to close.
    unsafe {
        CloseHandle(pty_in_read);
        CloseHandle(pty_out_write);
    }
    if result != 0 {
        unsafe {
            CloseHandle(pty_in_write);
            CloseHandle(pty_out_read);
        }
        return Err(io::Error::from_raw_os_error(result));
    }
    let pseudo_console = PseudoConsole { handle: hpc };

    let child = spawn_attached_process(&shell_command_line(), hpc)?;

    Ok((
        pseudo_console,
        SyncPipe(pty_in_write),
        SyncPipe(pty_out_read),
        child,
    ))
}

/// The shell gets neither a process group of its own nor the master's
/// "ignore Ctrl+C", which the master has from being started in one: either
/// leaves the shell ignoring Ctrl+C, so a Ctrl+C typed into the session would
/// stop nothing.
fn spawn_attached_process(command_line: &str, hpc: HPCON) -> io::Result<ChildProcess> {
    unsafe {
        let mut size: usize = 0;
        InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size);
        let mut buffer = vec![0_u8; size];
        let attribute_list = buffer.as_mut_ptr() as *mut core::ffi::c_void;
        if InitializeProcThreadAttributeList(attribute_list, 1, 0, &mut size) == 0 {
            return Err(last_error());
        }
        let update_ok = UpdateProcThreadAttribute(
            attribute_list,
            0,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
            hpc as *const core::ffi::c_void,
            std::mem::size_of::<HPCON>(),
            std::ptr::null_mut(),
            std::ptr::null(),
        );
        if !win_bool(update_ok) {
            DeleteProcThreadAttributeList(attribute_list);
            return Err(last_error());
        }

        let mut startup_info: STARTUPINFOEXW = std::mem::zeroed();
        startup_info.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        startup_info.lpAttributeList = attribute_list;

        let mut process_info: PROCESS_INFORMATION = std::mem::zeroed();
        let mut wide_cmd = to_wide(command_line);
        // No CREATE_NO_WINDOW here: it is not part of Microsoft's own ConPTY
        // sample and appears to interfere with the pseudo console attachment
        // itself rather than being a harmless no-op.
        let flags = EXTENDED_STARTUPINFO_PRESENT;
        SetConsoleCtrlHandler(None, 0);

        let ok = CreateProcessW(
            std::ptr::null(),
            wide_cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            flags,
            std::ptr::null(),
            std::ptr::null(),
            &startup_info.StartupInfo,
            &mut process_info,
        );

        DeleteProcThreadAttributeList(attribute_list);

        if !win_bool(ok) {
            return Err(last_error());
        }
        Ok(ChildProcess {
            process: process_info.hProcess,
            thread: process_info.hThread,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_held_reads_back_and_may_grow() {
        let held = Held {
            name: "work".to_owned(),
            shell_pid: 70_000,
            size: TermSize { cols: 48, rows: 31 },
        };
        let mut payload = held.encode();
        assert_eq!(Held::decode(&payload).unwrap(), held);
        payload.extend(b"said by a later holder");
        assert_eq!(Held::decode(&payload).unwrap(), held);
        assert!(Held::decode(&payload[..23]).is_err());
    }
}
