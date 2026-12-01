//! Terminal input for prompts: one reader thread, no-echo for secrets, and
//! the terminal put back on every exit path (Ctrl-C included).
//!
//! The reader thread serves tagged requests one at a time. A prompt that
//! closes while its read is pending leaves that read to finish; its line
//! comes back with the old tag and is dropped, so it never answers a later
//! prompt.

use std::io::{self, BufRead, IsTerminal, Write};
use std::sync::Mutex;
use std::sync::mpsc as std_mpsc;

use rustix::termios::{self, LocalModes, OptionalActions, Termios};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

/// Terminal settings at the first no-echo read, put back by [`restore`].
static SAVED: Mutex<Option<Termios>> = Mutex::new(None);

pub type Line = io::Result<Zeroizing<String>>;

pub struct Reader {
    requests: std_mpsc::Sender<(u64, bool)>,
    lines: mpsc::UnboundedReceiver<(u64, Line)>,
    next: u64,
}

impl Reader {
    pub fn spawn() -> Self {
        let (requests, rx) = std_mpsc::channel::<(u64, bool)>();
        let (tx, lines) = mpsc::unbounded_channel();
        std::thread::spawn(move || {
            while let Ok((tag, secret)) = rx.recv() {
                if tx.send((tag, read_line(secret))).is_err() {
                    break;
                }
            }
        });
        Self {
            requests,
            lines,
            next: 1,
        }
    }

    /// Asks for one line; its result comes from [`Reader::recv`] with the
    /// returned tag.
    pub fn request(&mut self, secret: bool) -> u64 {
        let tag = self.next;
        self.next += 1;
        // The thread only ends with the process.
        let _ = self.requests.send((tag, secret));
        tag
    }

    /// Cancel-safe.
    pub async fn recv(&mut self) -> Option<(u64, Line)> {
        self.lines.recv().await
    }
}

/// Reads one line now, on this thread: for questions asked before a
/// [`Reader`] exists.
pub fn read_now(secret: bool) -> Line {
    read_line(secret)
}

pub fn stdin_is_tty() -> bool {
    io::stdin().is_terminal()
}

fn read_line(secret: bool) -> Line {
    let stdin = io::stdin();
    let echo_off = secret && stdin.is_terminal() && echo(false);
    let mut line = Zeroizing::new(String::new());
    let read = stdin.lock().read_line(&mut line);
    if echo_off {
        echo(true);
    }
    if read? == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let len = line.trim_end_matches(['\n', '\r']).len();
    line.truncate(len);
    Ok(line)
}

/// Turns stdin echo on or off; false when the terminal refused.
fn echo(on: bool) -> bool {
    let stdin = io::stdin();
    let Ok(mut t) = termios::tcgetattr(&stdin) else {
        return false;
    };
    if let Ok(mut saved) = SAVED.lock() {
        saved.get_or_insert_with(|| t.clone());
    }
    t.local_modes.set(LocalModes::ECHO, on);
    // Keeps the newline visible after a hidden answer.
    t.local_modes.set(LocalModes::ECHONL, !on);
    termios::tcsetattr(&stdin, OptionalActions::Now, &t).is_ok()
}

/// Puts the terminal back as it was before the first no-echo read.
pub fn restore() {
    let saved = SAVED.lock().ok().and_then(|s| s.clone());
    if let Some(t) = saved {
        let _ = termios::tcsetattr(io::stdin(), OptionalActions::Now, &t);
    }
}

/// Writes a prompt label to stderr without a newline.
pub fn ask(label: &str) {
    let mut err = io::stderr();
    let _ = write!(err, "{label}: ");
    let _ = err.flush();
}

/// Gateway-supplied text (GP labels come from the portal, untrusted) with
/// control characters replaced, so it cannot drive the terminal.
pub fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn sanitize_strips_escapes() {
        assert_eq!(super::sanitize("Pass\x1b[2Jword\n"), "Pass?[2Jword?");
        assert_eq!(super::sanitize("Kennwort"), "Kennwort");
    }
}
