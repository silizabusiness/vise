//! CLI entrypoint for `vise-rbac` (HTTP/API proxy server + `verify-audit` subcommand).

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::net::SocketAddr;
use std::path::PathBuf;
use vise_rbac::audit::verify_jsonl_file;
use vise_rbac::server::{build_router, AppState};

#[derive(Parser)]
#[command(
    name = "vise-rbac",
    about = "VISE Multi-Tenant Capability RBAC Proxy, SHA-256 Audit Ledger & 3D Observatory Server"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the live VISE RBAC + Telemetry + Console server
    Serve {
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: SocketAddr,
        #[arg(long)]
        audit_log: Option<PathBuf>,
        #[arg(long)]
        static_dir: Option<PathBuf>,
    },
    /// Verify the SHA-256 hash chain integrity of an audit JSONL file
    VerifyAudit {
        #[arg(long)]
        file: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Serve {
            listen,
            audit_log,
            static_dir,
        } => {
            let state = AppState::bootstrap(audit_log)?;
            let app = build_router(state, static_dir);
            println!("VISE RBAC & Observatory listening on http://{listen}");
            let listener = tokio::net::TcpListener::bind(listen).await?;
            axum::serve(listener, app).await?;
        }
        Commands::VerifyAudit { file } => {
            let report = verify_jsonl_file(&file)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.valid {
                std::process::exit(1);
            }
        }
    }
    Ok(())
}
