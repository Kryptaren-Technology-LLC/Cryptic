//! `cryptic` — Cryptic CLI client.
//!
//! Subcommands: `login`, `enroll`, `up <service>`, `status`.
//!
//! Security posture: no RSA, no TLS downgrade, no secret ever printed. The
//! session token and device private keys live in `~/.cryptic/session.json`
//! (mode `0600`) and are redacted from `Debug` output.

mod api;
mod commands;
mod error;
mod keys;
mod prompt;
mod state;

use std::process::ExitCode;

use clap::{Parser, Subcommand};

pub use error::CliError;
pub use state::CliState;

/// Default API base; the CLI only speaks plain `http://`.
pub const DEFAULT_API_BASE: &str = "http://127.0.0.1:8080";

#[derive(Debug, Parser)]
#[command(
    name = "cryptic",
    version,
    about = "Cryptic zero-trust client: login, device enrolment and single-target tunnels",
    disable_help_subcommand = true
)]
pub struct Cli {
    /// API base URL (must be `http://host:port`).
    #[arg(long, global = true, default_value = DEFAULT_API_BASE, value_name = "URL")]
    pub api_base: String,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Authenticate and store the session token.
    Login {
        /// Organization slug.
        #[arg(long, value_name = "SLUG")]
        org: String,
        /// Account email.
        #[arg(long, value_name = "EMAIL")]
        email: String,
    },
    /// Generate device keys and enrol this device.
    Enroll {
        /// Human-readable device name.
        #[arg(long, value_name = "NAME")]
        name: String,
    },
    /// Open a single-target tunnel to one service.
    Up {
        /// Service name or id.
        #[arg(value_name = "SERVICE")]
        service: String,
    },
    /// Show session, trust level, devices and permissions.
    Status,
}

/// Initialises stderr logging. `RUST_LOG` controls verbosity; the default is
/// `warn` so routine output stays clean. No secret is ever logged.
fn init_tracing() {
    use tracing_subscriber::EnvFilter;

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();
    let cli = Cli::parse();

    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("cryptic: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), CliError> {
    let mut state = CliState::load()?;
    // An explicit `--api-base` wins; otherwise the persisted value is kept.
    if cli.api_base != DEFAULT_API_BASE || state.api_base.is_empty() {
        state.api_base = cli.api_base.clone();
    }

    match cli.command {
        Command::Login { org, email } => commands::login::run(&mut state, &org, &email).await,
        Command::Enroll { name } => commands::enroll::run(&mut state, &name).await,
        Command::Up { service } => commands::up::run(&state, &service).await,
        Command::Status => commands::status::run(&state).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).expect("parses")
    }

    #[test]
    fn parses_login() {
        let cli = parse(&["cryptic", "login", "--org", "acme", "--email", "a@b.c"]);
        assert_eq!(cli.api_base, DEFAULT_API_BASE);
        match cli.command {
            Command::Login { org, email } => {
                assert_eq!(org, "acme");
                assert_eq!(email, "a@b.c");
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parses_enroll() {
        let cli = parse(&["cryptic", "enroll", "--name", "laptop"]);
        match cli.command {
            Command::Enroll { name } => assert_eq!(name, "laptop"),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parses_up_with_global_api_base() {
        let cli = parse(&["cryptic", "--api-base", "http://10.0.0.1:9000", "up", "db"]);
        assert_eq!(cli.api_base, "http://10.0.0.1:9000");
        match cli.command {
            Command::Up { service } => assert_eq!(service, "db"),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parses_status() {
        let cli = parse(&["cryptic", "status"]);
        assert!(matches!(cli.command, Command::Status));
    }

    #[test]
    fn rejects_missing_required_args() {
        assert!(Cli::try_parse_from(["cryptic", "login", "--org", "acme"]).is_err());
        assert!(Cli::try_parse_from(["cryptic", "up"]).is_err());
        assert!(Cli::try_parse_from(["cryptic"]).is_err());
    }
}
