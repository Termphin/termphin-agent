//! Pure Win32 console text encoding and decoding - no syscalls, so it's
//! compiled and tested on every platform, not just the Windows build.

/// Decodes Win32-Input-Mode (`CSI Vk;Sc;Uc;Kd;Cs;Rc _`) back into plain
/// bytes - sshd's outer ConPTY wraps every keystroke this way once a pty is
/// allocated, and fails to recognize arrow keys as one unit under it
/// (`ESC[A` arrives as three separate `Vk=0` char events), which our inner
/// ConPTY then mis-delivers to the shell the same way. Decoding back to
/// plain bytes lets the inner ConPTY parse `ESC[A` itself.
/// `VK_BACK`, the Backspace key's virtual-key code.
const VK_BACK: u32 = 0x08;

/// `VK_ESCAPE`, the Escape key's virtual-key code.
const VK_ESCAPE: u32 = 0x1B;

/// `VK_MENU`, the Alt key's virtual-key code.
const VK_MENU: u32 = 0x12;

/// Either Ctrl key in a key event's control-key state.
const CTRL_PRESSED: u32 = 0x0004 | 0x0008;

/// Win32-input-mode `VK_ESCAPE` press + release sequence.
const WIN32_ESCAPE_KEY: &[u8] = b"\x1b[27;1;27;1;0;1_\x1b[27;1;27;0;0;1_";

#[derive(Default)]
pub(crate) struct Win32InputDecoder {
    pending: Vec<u8>,
    high_surrogate: Option<u16>,
}

impl Win32InputDecoder {
    pub(crate) fn feed(&mut self, data: &[u8]) -> Vec<u8> {
        self.pending.extend_from_slice(data);
        const MAX_BODY_LEN: usize = 40;

        let mut output = Vec::new();
        let mut i = 0;
        while i < self.pending.len() {
            if self.pending[i] == 0x1b && i + 1 < self.pending.len() && self.pending[i + 1] == b'['
            {
                let body_start = i + 2;
                // A body is only digits and semicolons, so the first byte that
                // is neither settles it: some other CSI (`ESC[H`), and waiting
                // for a `_` would strand it until the next keystroke.
                let mut end = body_start;
                while end < self.pending.len()
                    && end - body_start < MAX_BODY_LEN
                    && (self.pending[end].is_ascii_digit() || self.pending[end] == b';')
                {
                    end += 1;
                }
                if end < self.pending.len() && self.pending[end] == b'_' {
                    let body = self.pending[body_start..end].to_vec();
                    if let Some(decoded) = self.decode_body(&body) {
                        output.extend(decoded);
                        i = end + 1;
                        continue;
                    }
                } else if end == self.pending.len() && end - body_start < MAX_BODY_LEN {
                    // Still all body - the rest may be in the next read.
                    break;
                }
            }
            output.push(self.pending[i]);
            i += 1;
        }
        self.pending.drain(..i);
        output
    }

    /// One key event as the bytes a terminal would have sent for it.
    ///
    /// Backspace is the one key whose character is not those bytes: the
    /// outer ConPTY turns the DEL a terminal sends into `VK_BACK` carrying
    /// `0x08`, and handing `0x08` on makes the inner ConPTY read it as
    /// Ctrl+Backspace - which PSReadLine binds to deleting the whole word.
    /// So Backspace goes on as DEL again, and Ctrl+Backspace as `0x08`.
    ///
    /// A character the server's keyboard layout has no key for - the euro
    /// sign, an en dash, an arrow, an emoji - comes as Alt held over its
    /// numeric code, and is carried by the release of Alt alone.
    fn decode_body(&mut self, body: &[u8]) -> Option<Vec<u8>> {
        let text = std::str::from_utf8(body).ok()?;
        let mut parts = text.split(';');
        let vk: u32 = parts.next()?.parse().ok()?;
        let sc: u32 = parts.next()?.parse().ok()?;
        let uc: u32 = parts.next()?.parse().ok()?;
        let kd: u32 = parts.next()?.parse().ok()?;
        let cs: u32 = parts.next()?.parse().ok()?;
        let rc: u32 = parts.next()?.parse().ok()?;
        if vk == VK_ESCAPE {
            self.high_surrogate = None;
            return Some(format!("\x1b[{vk};{sc};{uc};{kd};{cs};{rc}_").into_bytes());
        }
        if uc == 0 || (kd != 1 && vk != VK_MENU) {
            return Some(Vec::new());
        }
        if vk == VK_BACK {
            self.high_surrogate = None;
            return Some(vec![if cs & CTRL_PRESSED != 0 { 0x08 } else { 0x7f }]);
        }
        let unit = uc as u16;
        if (0xD800..=0xDBFF).contains(&unit) {
            self.high_surrogate = Some(unit);
            return Some(Vec::new());
        }
        let scalar = if (0xDC00..=0xDFFF).contains(&unit) {
            let high = self.high_surrogate.take()?;
            0x10000 + (((high as u32 - 0xD800) << 10) | (unit as u32 - 0xDC00))
        } else {
            self.high_surrogate = None;
            unit as u32
        };
        let ch = char::from_u32(scalar)?;
        let mut buf = [0u8; 4];
        Some(ch.encode_utf8(&mut buf).as_bytes().to_vec())
    }
}

/// Turns the UTF-16 a console hands out into UTF-8, across reads: a console
/// gives the two halves of an emoji as two key presses, which one read may
/// end between.
#[derive(Default)]
pub(crate) struct Utf16Input {
    high_surrogate: Option<u16>,
}

impl Utf16Input {
    pub(crate) fn feed(&mut self, units: &[u16]) -> Vec<u8> {
        let mut units = self
            .high_surrogate
            .take()
            .into_iter()
            .chain(units.iter().copied())
            .collect::<Vec<_>>();
        if let Some(&last) = units.last()
            && (0xD800..=0xDBFF).contains(&last)
        {
            self.high_surrogate = units.pop();
        }
        String::from_utf16_lossy(&units).into_bytes()
    }
}

/// PowerShell's `cd` never touches the process's real directory, so there is
/// no `/proc/<pid>/cwd` equivalent to read from outside. Chains onto the
/// user's own `prompt` - never replaces it - and reports `$PWD` over an OSC
/// marker real terminals drop, as `REPLAY_END_MARKER` already does.
pub(crate) const CWD_PROMPT_HOOK: &str = "if (-not $function:__termphinOriginalPrompt) { \
    $function:__termphinOriginalPrompt = $function:prompt }; \
    function prompt { \
    [Console]::Out.Write([char]27 + ']5382;termphin-cwd;' + $PWD.Path + [char]7); \
    & $function:__termphinOriginalPrompt }";

/// The UTF-16LE base64 that PowerShell's `-EncodedCommand` expects.
pub(crate) fn base64_utf16le(text: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes: Vec<u8> = text
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(triple >> 18 & 0x3F) as usize] as char);
        out.push(ALPHABET[(triple >> 12 & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(triple >> 6 & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// [text] typed as keys: each character a key press and release in
/// win32-input-mode (`CSI Vk ; Sc ; Uc ; Kd ; Cs ; Rc _`), which the pseudo
/// console turns into key events carrying that character. How a reply to a
/// program's query reaches it on Windows, where the pseudo console drops an
/// escape sequence written to its input as it is.
pub(crate) fn typed_as_keys(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for unit in text.encode_utf16() {
        out.extend_from_slice(format!("\x1b[0;0;{unit};1;0;1_\x1b[0;0;{unit};0;0;1_").as_bytes());
    }
    out
}

/// Expands standalone `ESC` writes into win32-input-mode `VK_ESCAPE` key events
/// for ConPTY's input pipe. Because `attach` enables
/// `ENABLE_VIRTUAL_TERMINAL_INPUT`, `sshd`'s outer ConPTY collapses a client's
/// `VK_ESCAPE` into a bare `0x1B` byte, which the inner ConPTY's VT parser can
/// stall or drop instead of delivering as an Escape keypress. Real multi-byte
/// VT sequences (`ESC[A`, `ESC x`, win32-input events) are passed through.
pub(crate) fn for_conpty_input(data: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    if !data.is_empty() && data.iter().all(|&byte| byte == 0x1b) {
        let mut out = Vec::with_capacity(data.len() * WIN32_ESCAPE_KEY.len());
        for _ in data {
            out.extend_from_slice(WIN32_ESCAPE_KEY);
        }
        std::borrow::Cow::Owned(out)
    } else {
        std::borrow::Cow::Borrowed(data)
    }
}

#[cfg(test)]
mod base64_tests {
    use super::base64_utf16le;

    #[test]
    fn matches_powershell_encoded_command_format() {
        // What `[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('hi'))` returns.
        assert_eq!(base64_utf16le("hi"), "aABpAA==");
    }

    #[test]
    fn pads_every_input_length() {
        assert_eq!(base64_utf16le("a"), "YQA=");
        assert_eq!(base64_utf16le("ab"), "YQBiAA==");
        assert_eq!(base64_utf16le("abc"), "YQBiAGMA");
        assert_eq!(base64_utf16le(""), "");
    }

    #[test]
    fn the_real_hook_round_trips_back_to_itself() {
        let encoded = base64_utf16le(super::CWD_PROMPT_HOOK);
        assert!(
            !encoded.contains(' '),
            "must survive a command line unquoted"
        );
        assert_eq!(encoded.len() % 4, 0);
    }
}

#[cfg(test)]
mod utf16_input_tests {
    use super::Utf16Input;

    #[test]
    fn an_emoji_split_between_two_reads_stays_whole() {
        let units = "a€😀b".encode_utf16().collect::<Vec<_>>();
        for split in 0..=units.len() {
            let mut input = Utf16Input::default();
            let mut out = input.feed(&units[..split]);
            out.extend(input.feed(&units[split..]));
            assert_eq!(out, "a€😀b".as_bytes(), "split at {split}");
        }
    }

    #[test]
    fn half_an_emoji_followed_by_a_letter_does_not_swallow_the_letter() {
        let mut input = Utf16Input::default();
        assert!(input.feed(&[0xD83D]).is_empty());
        assert_eq!(input.feed(&[u16::from(b'x')]), "\u{fffd}x".as_bytes());
    }
}

#[cfg(test)]
mod win32_input_decoder_tests {
    use super::Win32InputDecoder;

    #[test]
    fn decodes_a_real_captured_up_arrow_into_plain_esc_bracket_a() {
        // Captured from a real session: three raw char events (Vk=0) for
        // ESC, '[', 'A', not one up-arrow. Used to print "[A".
        let raw: &[u8] = &[
            0x1b, 0x5b, 0x30, 0x3b, 0x30, 0x3b, 0x32, 0x37, 0x3b, 0x31, 0x3b, 0x30, 0x3b, 0x31,
            0x5f, 0x1b, 0x5b, 0x30, 0x3b, 0x30, 0x3b, 0x39, 0x31, 0x3b, 0x31, 0x3b, 0x30, 0x3b,
            0x31, 0x5f, 0x1b, 0x5b, 0x30, 0x3b, 0x30, 0x3b, 0x36, 0x35, 0x3b, 0x31, 0x3b, 0x30,
            0x3b, 0x31, 0x5f,
        ];
        let mut decoder = Win32InputDecoder::default();
        assert_eq!(decoder.feed(raw), vec![0x1b, b'[', b'A']);
    }

    #[test]
    fn key_up_events_are_dropped_so_a_letter_is_not_doubled() {
        // Real captured key-down/key-up pair for the letter 'e'.
        let raw: &[u8] = &[
            0x1b, 0x5b, 0x36, 0x39, 0x3b, 0x31, 0x38, 0x3b, 0x31, 0x30, 0x31, 0x3b, 0x31, 0x3b,
            0x30, 0x3b, 0x31, 0x5f, 0x1b, 0x5b, 0x36, 0x39, 0x3b, 0x31, 0x38, 0x3b, 0x31, 0x30,
            0x31, 0x3b, 0x30, 0x3b, 0x30, 0x3b, 0x31, 0x5f,
        ];
        let mut decoder = Win32InputDecoder::default();
        assert_eq!(decoder.feed(raw), b"e".to_vec());
    }

    #[test]
    fn a_sequence_split_across_two_reads_still_decodes() {
        let mut decoder = Win32InputDecoder::default();
        let first = decoder.feed(b"\x1b[0;0;65;1;0");
        assert!(first.is_empty(), "incomplete sequence should not emit yet");
        let second = decoder.feed(b";1_");
        assert_eq!(second, vec![b'A']);
    }

    #[test]
    fn plain_text_with_no_escape_sequences_passes_through_unchanged() {
        let mut decoder = Win32InputDecoder::default();
        assert_eq!(decoder.feed(b"hello"), b"hello".to_vec());
    }

    #[test]
    fn an_escape_byte_not_followed_by_a_bracket_is_forwarded_literally() {
        let mut decoder = Win32InputDecoder::default();
        assert_eq!(decoder.feed(b"\x1bX"), vec![0x1b, b'X']);
    }

    #[test]
    fn a_csi_sequence_with_no_underscore_terminator_is_forwarded_literally() {
        // A plain xterm sequence arriving unwrapped.
        let mut decoder = Win32InputDecoder::default();
        let input = b"\x1b[Hrest";
        assert_eq!(decoder.feed(input), input.to_vec());
    }

    /// Toolbar keys arrive as one raw char event per byte of their sequence.
    #[test]
    fn the_special_keys_the_toolbar_sends_all_survive_a_round_trip() {
        for (name, sequence) in [
            ("up", "\x1b[A"),
            ("down", "\x1b[B"),
            ("right", "\x1b[C"),
            ("left", "\x1b[D"),
            ("home", "\x1b[H"),
            ("end", "\x1b[F"),
            ("page up", "\x1b[5~"),
            ("page down", "\x1b[6~"),
            ("insert", "\x1b[2~"),
            ("delete", "\x1b[3~"),
            ("f1", "\x1bOP"),
            ("f5", "\x1b[15~"),
            ("f12", "\x1b[24~"),
            ("tab", "\t"),
            ("escape", "\x1b"),
            ("ctrl-c", "\x03"),
            ("ctrl-d", "\x04"),
            ("enter", "\r"),
        ] {
            let wrapped: String = sequence
                .bytes()
                .map(|b| format!("\x1b[0;0;{b};1;0;1_"))
                .collect();
            let mut decoder = Win32InputDecoder::default();
            assert_eq!(
                decoder.feed(wrapped.as_bytes()),
                sequence.as_bytes().to_vec(),
                "{name} did not survive decoding"
            );
        }
    }

    /// Unwrapped, the same keys must pass through, not wait for a terminator.
    #[test]
    fn unwrapped_special_keys_are_not_swallowed() {
        for sequence in [
            "\x1b[A", "\x1b[H", "\x1b[F", "\x1b[5~", "\x1b[3~", "\x1bOP", "\x1b[15~",
        ] {
            let mut decoder = Win32InputDecoder::default();
            assert_eq!(
                decoder.feed(sequence.as_bytes()),
                sequence.as_bytes().to_vec(),
                "{sequence:?} was swallowed"
            );
        }
    }

    /// `€` and then `😀`, the way the outer ConPTY types a character no key
    /// of the layout has: Alt down, its code on the numeric pad, Alt up.
    #[test]
    fn a_character_typed_as_alt_and_its_code_comes_through() {
        let typed = |unit: u16| {
            format!(
                "\x1b[18;56;0;1;2;1_\x1b[97;79;0;1;2;1_\x1b[97;79;0;0;2;1_\x1b[18;56;{unit};0;0;1_"
            )
        };
        let mut decoder = Win32InputDecoder::default();
        assert_eq!(decoder.feed(typed(0x20AC).as_bytes()), "€".as_bytes());
        let mut units = [0u16; 2];
        '😀'.encode_utf16(&mut units);
        assert!(decoder.feed(typed(units[0]).as_bytes()).is_empty());
        assert_eq!(decoder.feed(typed(units[1]).as_bytes()), "😀".as_bytes());
    }

    #[test]
    fn letting_go_of_alt_alone_types_nothing() {
        let mut decoder = Win32InputDecoder::default();
        let decoded = decoder.feed(b"\x1b[18;56;0;1;2;1_\x1b[18;56;0;0;0;1_");
        assert!(decoded.is_empty());
    }

    /// What the outer ConPTY makes of the DEL a terminal sends for
    /// Backspace: `VK_BACK` carrying `0x08`.
    #[test]
    fn backspace_goes_on_as_del_so_powershell_deletes_one_character() {
        let mut decoder = Win32InputDecoder::default();
        let decoded = decoder.feed(b"\x1b[8;14;8;1;0;1_\x1b[8;14;8;0;0;1_");
        assert_eq!(decoded, vec![0x7f]);
    }

    #[test]
    fn ctrl_backspace_still_deletes_the_word() {
        let mut decoder = Win32InputDecoder::default();
        assert_eq!(decoder.feed(b"\x1b[8;14;127;1;8;1_"), vec![0x08]);
    }

    #[test]
    fn vk_escape_key_event_passes_through_as_win32_input() {
        let mut decoder = Win32InputDecoder::default();
        let raw = b"\x1b[27;1;27;1;0;1_\x1b[27;1;27;0;0;1_";
        assert_eq!(decoder.feed(raw), raw.to_vec());
    }

    #[test]
    fn a_polish_letter_arrives_as_utf8() {
        let mut decoder = Win32InputDecoder::default();
        let decoded = decoder.feed(b"\x1b[0;0;261;1;0;1_\x1b[0;0;380;1;0;1_");
        assert_eq!(decoded, "ąż".as_bytes().to_vec());
    }

    #[test]
    fn surrogate_pair_reassembles_into_one_astral_character() {
        // U+1F600 (grinning face) as UTF-16 surrogates: 0xD83D 0xDE00.
        let high = 0xD83Du32;
        let low = 0xDE00u32;
        let seq = format!("\x1b[0;0;{high};1;0;1_\x1b[0;0;{low};1;0;1_");
        let mut decoder = Win32InputDecoder::default();
        let decoded = decoder.feed(seq.as_bytes());
        assert_eq!(decoded, "😀".as_bytes().to_vec());
    }
}

#[cfg(test)]
mod typed_as_keys_tests {
    use super::typed_as_keys;

    #[test]
    fn each_character_is_pressed_and_released() {
        assert_eq!(
            typed_as_keys("\u{1b}?"),
            b"\x1b[0;0;27;1;0;1_\x1b[0;0;27;0;0;1_\x1b[0;0;63;1;0;1_\x1b[0;0;63;0;0;1_".to_vec()
        );
    }
}

#[cfg(test)]
mod for_conpty_input_tests {
    use super::{WIN32_ESCAPE_KEY, for_conpty_input};

    #[test]
    fn standalone_escape_expands_to_win32_vk_escape_pair() {
        assert_eq!(for_conpty_input(b"\x1b").as_ref(), WIN32_ESCAPE_KEY);
    }

    #[test]
    fn repeated_bare_escapes_expand_each_key() {
        let mut expected = Vec::new();
        expected.extend_from_slice(WIN32_ESCAPE_KEY);
        expected.extend_from_slice(WIN32_ESCAPE_KEY);
        assert_eq!(for_conpty_input(b"\x1b\x1b").as_ref(), &expected[..]);
    }

    #[test]
    fn escape_sequences_and_regular_text_pass_through_unchanged() {
        assert_eq!(for_conpty_input(b"\x1b[A").as_ref(), b"\x1b[A");
        assert_eq!(for_conpty_input(b"\x1b[27u").as_ref(), b"\x1b[27u");
        assert_eq!(for_conpty_input(b"\x1bx").as_ref(), b"\x1bx");
        assert_eq!(for_conpty_input(b"hello").as_ref(), b"hello");
        assert_eq!(for_conpty_input(b"").as_ref(), b"");
    }
}
