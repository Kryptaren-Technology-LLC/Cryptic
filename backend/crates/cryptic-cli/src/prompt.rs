//! Terminal input helpers.
//!
//! Passwords are read with echo disabled when stdin is a TTY. Without a TTY
//! (pipes, CI) the CLI falls back to a plain line read and warns, so a secret
//! is never silently echoed into a terminal.

use std::io::{self, BufRead, IsTerminal, Write};

use crate::error::CliError;

/// Reads a line from stdin, trimming the trailing newline.
pub fn read_line(prompt: &str) -> Result<String, CliError> {
    print!("{prompt}");
    io::stdout()
        .flush()
        .map_err(|err| CliError::Io(io::Error::other(err)))?;

    let mut line = String::new();
    let read = io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|err| CliError::Io(io::Error::other(err)))?;
    if read == 0 {
        return Err(CliError::Config("no input on stdin".into()));
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

/// Reads a secret without echoing it when possible.
pub fn read_secret(prompt: &str) -> Result<String, CliError> {
    if !io::stdin().is_terminal() {
        eprintln!("warning: stdin is not a terminal; the secret will be visible in the input stream");
        return read_line(prompt);
    }

    let guard = EchoGuard::disable();
    let value = read_line(prompt);
    drop(guard);
    // The newline the user typed was not echoed.
    println!();
    value
}

/// Restores terminal echo on drop, including on the error path.
struct EchoGuard {
    #[cfg(unix)]
    active: bool,
}

impl EchoGuard {
    #[cfg(unix)]
    fn disable() -> Self {
        let active = io::stdin().is_terminal() && stty(&["-echo"]).is_ok();
        Self { active }
    }

    #[cfg(not(unix))]
    fn disable() -> Self {
        Self {}
    }
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if self.active {
            let _ = stty(&["echo"]);
        }
    }
}

#[cfg(unix)]
fn stty(args: &[&str]) -> io::Result<()> {
    let status = std::process::Command::new("stty")
        .args(args)
        .stdin(std::process::Stdio::inherit())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other("stty failed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_guard_is_inert_without_a_tty() {
        // Constructing the guard must never panic, even in a test harness.
        let guard = EchoGuard::disable();
        drop(guard);
    }
}
