# Changelog

## 0.28.0 - 2026-12-30

- On Windows, a running session moves to a newly installed version of the agent once nobody is attached, as it does on Linux and macOS: the shell, the program in it and the scrollback stay. A version that fails to take over leaves the session with the old one. Sessions started by 0.27.0 or older stay on their version until they end.
- On Windows, a crash of the agent no longer ends the session's shell: the agent starts again and picks the session up.
- On Windows, a command or an agent started from a shell inside the session's shell - `powershell` or `cmd` typed at the prompt - is recognised, with its keyboard, status and notifications. Only the inner shell was seen before.
- On Windows, two devices opening the same new session at the same moment always get one session.

## 0.27.0 - 2026-12-30

- `attach` ends with an error, not with success, when the session lets a client go for falling more than 8 MB behind. The session runs on, and an app that read the success as the session's end closed its tab for good.
- On Windows, characters the keyboard layout has no key for - the euro sign, dashes, arrows, emoji - reach the session instead of disappearing.
- A terminal's own answers - where the cursor is, what it can do - no longer count as typing. On Alpine and other systems with busybox's shell, which asks at every prompt, a long command's end was never announced.
- An attached client is told when another device renamed the session, with `OSC 5388;termphin-name;<name>`. It went on under the old name, and after its next reconnect found a new shell there instead of the session.
- The notice of a command that wrote nothing no longer quotes the command line itself.

## 0.26.0 - 2026-12-24

- An attached client is told which program has the terminal, with `OSC 5387;termphin-program;<name>` on every attach and change: empty for the shell, and followed by `;agent` when the program reported itself over OSC 7501, which reaches through `ssh` and out of a wrapper script. In tmux it is the program in the active pane. The app uses it to pick the keyboard and to keep shell suggestions out of other programs.

## 0.25.0 - 2026-12-22

- A program that only waits for its background tasks says so. Claude Code lists each task with a title over OSC 7501; the status line's seventh field and the activity's `program` in presence now carry how many it waits for and what the oldest is about, next to the message older apps show.
- A server or a watcher an agent leaves running after its turn no longer makes the session read as working once the finished turn has been seen: the agent is idle, with that task.

## 0.24.0 - 2026-12-20

- `termphin-agent restore [name...]` starts again the sessions a restart stopped, all of them when no name is given, without attaching: each comes back in its saved directory with its scrollback and waits for a client, the way opening it would have brought it back. It prints each session it started, skips one that is already running or gone, so asking twice does no harm, and gives the shells `TERM=xterm-256color` when the command channel carries none. The app runs it for "Restore all".

## 0.23.1 - 2026-12-16

- A resize keeps what a program drew at the bottom of the screen. Shrinking the terminal moves the top rows into scrollback instead of cutting rows off the bottom, and growing it brings them back, so a program that repaints itself from the top after a resize - Claude Code, for one - lands where it expects. Before, every keyboard opening or closing on a phone left lost or doubled lines in the session, and every reattach replayed them.
- A shorter device attaching gets the bottom of the screen including the empty row a program's frame ends on, and the cursor stays on its row when the width changes.

## 0.23.0 - 2026-12-01

- Escape (`Esc`) now reaches programs inside Windows ConPTY sessions reliably. `Win32InputDecoder` preserves `VK_ESCAPE` win32-input events instead of collapsing them to a bare `0x1B`, and the Windows master (`for_conpty_input`) expands standalone `0x1B` writes from `ENABLE_VIRTUAL_TERMINAL_INPUT` attach clients back into `VK_ESCAPE` press/release key events so full-screen TUIs such as Claude Code receive them.
- Updated installer script URLs to `/agent/install.sh` and `/agent/install.ps1` in `README.md` and `scripts/`.

## 0.22.0 - 2026-11-27

- Sessions speak the OSC 7501 Program Status Protocol. The master answers its support query - Claude Code and others report only once a terminal does - and a program that reports becoming blocked on the user (a permission, a question, a sign-in), done or failed gets a notification saying so, with its own line: "Claude Code needs your permission - approve Bash". Blocked is announced as `quiet` and done or failed as `finished`, so the app's switches for those kinds hold. A program that reports is no longer guessed at from silence, and its OSC 9/777/99 notifications are not relayed twice.
- What the program reports is in the status line's seventh field and in presence as the activity's `program`: state, kind of block, program and message.
- `termphin-agent hook claude|codex` hands the session a Claude Code hook event or Codex `notify` call, through `TERMPHIN_SESSION` and a new `FRAME_PROGRAM_STATUS` frame, for agents in tmux (which drops OSC 7501) or too old to report. `termphin-agent hooks install|remove|status` puts those hooks into `~/.claude/settings.json` and `~/.codex/config.toml`, keeping everything else and a copy of each file. Permission prompts name the tool, never what it runs.
- A finished turn quotes the last two sentences the agent said, from a Claude Code `Stop` hook or Codex's `notify`; a bare `done` waits a moment and a half for them. A session keeps its own id (`TERMPHIN_SESSION_ID`), so a hook still finds it after a rename; a shell started before that, in a session whose master was upgraded in place, is found by the hook through its own ancestors and the `shell_pid` every master now records, so nothing needs restarting. Windows sessions speak OSC 7501 too, the support reply typed in as key presses since the pseudo console drops it otherwise, and `hooks install` works there. Antigravity is named as such.
- A finished turn says more, read without changing anything on the machine: the agent's last reply, from its own report or else the transcript Claude Code or Codex keeps, and the commands it started through a shell that are still running ("Still running: npm run dev"), leaving out what it had running at rest such as its MCP servers. Every lookup gives up quietly and the notification goes out as before.
- A Windows attach client exits when the app's pipe closes, instead of staying attached to a session nobody sees. A Windows app started inside a job that forbids breaking away can start sessions again.

## 0.21.0 - 2026-11-21

- `attach --stdio <cols>x<rows>` runs the client on plain pipes instead of a terminal, for an app on the same machine that starts it as a process: no raw mode, the size given up front, and later sizes typed in as `ESC ] 5386;size;<cols>;<rows> BEL`. A pipe passes that message on Windows too, where a console would swallow it.

## 0.20.1 - 2026-11-20

- Control and device names work on Windows. A Windows console swallows every OSC typed into it, so the app's messages never reached the session there. An app can now name its device when it attaches (`attach --device <id;kind;name>`) and take a session, or say it went to the background and came back, with commands of their own: `termphin-agent take|away|back <session> <device id>`. On Linux and macOS the typed messages keep working for older apps.
- Windows sessions report what they are doing too - idle, working, waiting or running - naming the program the shell is running, so the apps show it on the session's row as they do for Linux and macOS.

## 0.20.0 - 2026-11-20

- With live presence set up by the app, each session reports the server's sessions - sealed with a key only the user's devices hold - when it starts, every five minutes and when it ends, so the apps show them without connecting. `termphin-agent presence` sends one report; the app runs it from the user's crontab every five minutes and at boot, so a machine without sessions shows as online too. Renaming a session reports at once.
- An app can say which device it is when it attaches (`OSC 5386;device;…`); the session lists the devices attached to it as a fifth field of `list` and in its presence reports, which are sent as soon as a device attaches or leaves.
- The presence report says what each session is doing - idle at the prompt, working, waiting for an answer, or running quietly - and names the program the way notifications do; on Linux and macOS.
- Sessions stopped by a reboot or a signal are reported as restorable, so the apps keep them; a session stopped while the system shuts down, or the last one left, reports the machine offline at once (best effort, two seconds).
- A relay file ending in `quiet` keeps the key for live status but sends no notification, for machines whose notifications are off.
- Control: an app that attaches with `--control` joins as a viewer while another device holds the session, leaving its size alone, and takes the session only when it asks (`OSC 5386;control;take`). Each such app is told whether it holds the session, the size the session runs at and which device holds it. Older apps keep taking the session by attaching or typing, as before.

## 0.18.1 - 2026-11-16

- A phone that comes back to a session is shown it at its own size. A line that wrapped across the top of the screen is no longer torn in two, a phone shorter than the screen was (its keyboard open) no longer gets a run of empty lines in the middle of the output, and a taller one no longer loses the lines that were just above the screen.

## 0.18.0 - 2026-11-15

- A phone that goes to the background can say so, and while every phone attached is away the session's notifications go through the relay as if none were attached. An iPhone keeps its connection open while iOS has the app frozen, so until now a command finishing behind a minimized app was only announced once the app came back.
- A phone that comes back is told where the output queued while it was away ends, so the app does not announce again what the relay already delivered.

## 0.17.2 - 2026-11-15

- On Windows, Backspace deletes one character again, not the whole word before the cursor. Ctrl+Backspace still deletes the word.
- On Windows, letters outside ASCII - Polish ones, among others - come through intact both ways.

## 0.17.1 - 2026-11-14

- A program that stopped while a phone was attached is not announced once the phone has left: whoever put it away saw the stop on screen.

## 0.17.0 - 2026-11-14

- A program that worked for 20 seconds or more and then stops while it still holds the terminal - an AI agent waiting for an answer, an installer asking to continue - announces it, with no setup and whichever program it is, unless you were typing into it. A log that just went still (`tail -f`, `docker compose up`) does not: the program has to read keys one by one, as interactive programs do, or show a question.
- A command announced as stopped is not announced again when it ends without having written anything since.
- The helper's own notifications say which kind they are and carry a version without the quoted line, so the app and the relay can follow the user's settings for each kind.
- Notifications name the command, not its wrapper: `dnf update` for `sudo dnf update -y`, `deploy.sh prod` for a script, `gemini` for a tool run by node - never anything from the first option on, where passwords and tokens go.
- A notification quotes the last line the command wrote (`Complete!`), or the question a stopped program is asking.
- A long command that hands the terminal straight to the next one, as in `dnf update -y; reboot`, announces its end too.
- macOS sessions name the command as well, from its arguments.
- Windows sessions tell the app which version runs them, so the app no longer reports every Windows session as started with an older helper.
- Windows sessions announce long commands and programs that went quiet, and pass a program's own notifications to the relay while no phone is attached, like the other systems.

## 0.16.0 - 2026-11-14

- A running session moves to a newly installed version on its own, the next time nobody is attached: the shell and everything in it keep running, and the scrollback and resume position carry over.
- A session tells the app which version runs it, so the app can say what an older session is missing.

## 0.15.0 - 2026-11-14

- `termphin notify [title] [body]` shows a notification in Termphin, for the end of a long command or as a Claude Code hook.
- A notification a program asks for while no phone is attached goes out through Termphin's relay, once the app has set the server up for push. It names the session, so tapping it opens that session.
- A command that runs for 30 seconds or more announces its end, in any shell and with no setup, unless you were typing into it.

## 0.14.0 - 2026-11-13

- Scrollback kept and replayed is 10 000 rows, up from 2000.
- The scrollback snapshot is only written when something changed.

## 0.13.0 - 2026-10-08

- Fixed history losing its colours on reattach.

## 0.12.1 - 2026-10-05

- Fixed Ctrl+C not stopping a running command in a Windows session.

## 0.12.0 - 2026-09-22

- `attach --resume <epoch>:<offset>` sends only the output missed since that position, falling back to a replay. Unix only.
- A replay or resume ends with `OSC 5383;termphin-offset;<epoch>:<offset>`, where live output starts.
- `termphin` command line: `attach`, `new`, `ls`, installed by `install.sh` and `install.ps1`. `Ctrl-\` then `d` detaches.
- With several clients, the session takes the size of whichever attached or typed last.
- The shell has `TERMPHIN_SESSION` set, and `attach` refuses to run inside a session.
- Fixed a Windows session staying listed after its shell exited.
- Fixed Windows clients shrinking each other on resize.

## 0.11.0 - 2026-08-28

- Fixed restores coming back with stale scrollback.
- Fixed an attach that could hang forever while starting a session.
- An unreachable control socket no longer counts as a dead session.
- `list` no longer stops at the first failing session.
- `kill` delivers the exit frame and the shell's last output.
- Windows is built and linted on every push.

## 0.10.1 - 2026-08-19

- Added macOS support, x86_64 and aarch64.

## 0.10.0 - 2026-08-16

- Reattach replays the real screen state instead of raw output, so redraws no longer scatter text.
- Scrollback is replayed as plain text into the client's own scrollback.
- Full-screen apps (vim, htop, less) come back exactly as they were.
- The window title is restored on reattach and survives reboots.
- The reboot-restored marker is sent on every replay.
- Saved scrollback restores exactly after a crash.
- Resizes keep the server-side screen in sync.
