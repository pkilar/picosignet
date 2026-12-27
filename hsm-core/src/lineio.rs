//! Newline-delimited line reassembly from USB packets, with an on-device size
//! cap.
//!
//! USB CDC-ACM delivers arbitrary 64-byte chunks; requests are framed by `\n`.
//! The device caps a line at 16 KiB (vs the enclave's 256 KiB — the largest
//! legitimate request, an RSA-8192 key with 100 principals, is ~6 KiB). An
//! oversize line is drained to the next newline and reported as an error.

use alloc::vec::Vec;
use zeroize::Zeroize;

/// Maximum accepted request line length.
pub const MAX_LINE: usize = 16 * 1024;

/// The response to an [`Event::TooLong`] line, without the trailing newline.
/// Shared by the firmware and the simulator so both answer identically.
pub const TOO_LONG_RESPONSE: &[u8] = br#"{"error":"request too large (max 16384 bytes)"}"#;

/// A completed event from the assembler.
pub enum Event {
    /// A full request line (newline stripped).
    Line(Vec<u8>),
    /// The line exceeded [`MAX_LINE`] and was discarded.
    TooLong,
}

/// Accumulates bytes into newline-delimited lines.
///
/// Lines carry PINs (`unlock`, `changePin`), so the assembler never leaves a
/// copy behind in freed heap: it grows its buffer itself, wiping the old one,
/// wipes a discarded over-long line, and wipes what it holds when dropped.
/// The caller owns (and should wipe) each [`Event::Line`] it is handed.
#[derive(Default)]
pub struct LineAssembler {
    buf: Vec<u8>,
    overflowed: bool,
}

impl Drop for LineAssembler {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

impl LineAssembler {
    pub fn new() -> Self {
        LineAssembler::default()
    }

    /// Feed one byte. Returns an [`Event`] when a line terminates.
    pub fn push(&mut self, b: u8) -> Option<Event> {
        if b == b'\n' {
            if self.overflowed {
                self.overflowed = false;
                self.buf.clear();
                return Some(Event::TooLong);
            }
            // Tolerate CRLF by trimming a trailing CR.
            if self.buf.last() == Some(&b'\r') {
                self.buf.pop();
            }
            return Some(Event::Line(core::mem::take(&mut self.buf)));
        }
        if self.overflowed {
            return None; // draining until newline
        }
        if self.buf.len() >= MAX_LINE {
            self.overflowed = true;
            self.buf.zeroize();
            return None;
        }
        if self.buf.len() == self.buf.capacity() {
            // `push` would reallocate and free the old buffer unwiped.
            let mut bigger = Vec::with_capacity((self.buf.capacity() * 2).clamp(64, MAX_LINE));
            bigger.extend_from_slice(&self.buf);
            self.buf.zeroize();
            self.buf = bigger;
        }
        self.buf.push(b);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drive(a: &mut LineAssembler, data: &[u8]) -> Vec<Event> {
        let mut out = Vec::new();
        for &b in data {
            if let Some(e) = a.push(b) {
                out.push(e);
            }
        }
        out
    }

    #[test]
    fn too_long_response_names_the_limit() {
        let text = core::str::from_utf8(TOO_LONG_RESPONSE).unwrap();
        assert!(text.contains(&alloc::format!("(max {MAX_LINE} bytes)")));
    }

    /// The assembler grows its own buffer (wiping the old one); a line that
    /// crosses many growth steps, and one exactly at the cap, still arrive
    /// whole.
    #[test]
    fn long_lines_survive_buffer_growth() {
        let mut a = LineAssembler::new();
        for len in [1, 63, 64, 65, 1000, MAX_LINE] {
            let line: Vec<u8> = (0..len).map(|i| b'a' + (i % 26) as u8).collect();
            let mut data = line.clone();
            data.push(b'\n');
            let events = drive(&mut a, &data);
            assert_eq!(events.len(), 1, "{len}");
            match &events[0] {
                Event::Line(got) => assert_eq!(got, &line, "{len}"),
                Event::TooLong => panic!("{len}: unexpected TooLong"),
            }
        }
        let mut data = alloc::vec![b'x'; MAX_LINE + 1];
        data.push(b'\n');
        assert!(matches!(drive(&mut a, &data)[..], [Event::TooLong]));
    }

    #[test]
    fn splits_lines_and_trims_cr() {
        let mut a = LineAssembler::new();
        let events = drive(&mut a, b"hello\r\nworld\n");
        assert_eq!(events.len(), 2);
        match &events[0] {
            Event::Line(v) => assert_eq!(v, b"hello"),
            _ => panic!(),
        }
        match &events[1] {
            Event::Line(v) => assert_eq!(v, b"world"),
            _ => panic!(),
        }
    }

    #[test]
    fn reports_oversize() {
        let mut a = LineAssembler::new();
        let big = vec![b'x'; MAX_LINE + 100];
        let mut events = drive(&mut a, &big);
        assert!(events.is_empty());
        events = drive(&mut a, b"\n");
        assert!(matches!(events.as_slice(), [Event::TooLong]));
        // Recovers for the next line.
        let after = drive(&mut a, b"ok\n");
        assert!(matches!(after.as_slice(), [Event::Line(_)]));
    }

    /// Lengths of the lines, or None for a TooLong, plus their contents.
    fn outcomes(events: Vec<Event>) -> Vec<Option<Vec<u8>>> {
        events
            .into_iter()
            .map(|e| match e {
                Event::Line(l) => Some(l),
                Event::TooLong => None,
            })
            .collect()
    }

    /// What the framing rules say a stream contains.
    fn model(stream: &[u8]) -> Vec<Option<Vec<u8>>> {
        let mut segments: Vec<&[u8]> = stream.split(|&b| b == b'\n').collect();
        segments.pop(); // the unterminated tail is not a line yet
        segments
            .into_iter()
            .map(|s| (s.len() <= MAX_LINE).then(|| s.strip_suffix(b"\r").unwrap_or(s).to_vec()))
            .collect()
    }

    // Breaks if the cap moves by one, CR stops counting toward it or being
    // trimmed (only one, only at the end), or an over-long line costs the next.
    #[test]
    fn the_cap_counts_every_byte_before_the_newline_and_resyncs() {
        for (body, ending, fits) in [
            (MAX_LINE - 1, "\n", true),
            (MAX_LINE - 1, "\r\n", true),
            (MAX_LINE, "\n", true),
            (MAX_LINE, "\r\n", false),
            (MAX_LINE + 1, "\n", false),
            (3 * MAX_LINE, "\r\n", false),
        ] {
            let mut data = alloc::vec![b'x'; body];
            data.extend_from_slice(ending.as_bytes());
            data.extend_from_slice(b"a\rb\r\r\n\n");
            let got = outcomes(drive(&mut LineAssembler::new(), &data));
            let first = fits.then(|| alloc::vec![b'x'; body]);
            let want = [first, Some(b"a\rb\r".to_vec()), Some(Vec::new())];
            assert_eq!(got, want, "body {body} ending {ending:?}");
        }
    }

    // Breaks if assembly depends on where packet boundaries fall, or any state
    // (overflow flag, buffer) carries over from one line into the next.
    #[test]
    fn random_streams_in_random_chunks_match_the_framing_rules() {
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let mut below = move |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % n as u64) as usize
        };
        for round in 0..30 {
            let mut stream = Vec::new();
            for _ in 0..1 + below(12) {
                let len = match below(6) {
                    0 => MAX_LINE - 2 + below(5),
                    1 => MAX_LINE + below(MAX_LINE),
                    _ => below(100),
                };
                for i in 0..len {
                    stream.push(if i % 17 == 3 || i + 1 == len && below(2) == 0 {
                        b'\r'
                    } else {
                        below(255) as u8 | 0x20
                    });
                }
                stream.push(b'\n');
            }
            stream.extend_from_slice(b"unterminated");

            let mut a = LineAssembler::new();
            let mut events = Vec::new();
            let mut rest = stream.as_slice();
            while !rest.is_empty() {
                let (chunk, tail) = rest.split_at((1 + below(64)).min(rest.len()));
                events.extend(drive(&mut a, chunk));
                rest = tail;
            }
            assert!(outcomes(events) == model(&stream), "round {round}");
        }
    }
}
