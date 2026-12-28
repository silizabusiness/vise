//! CLI runner for the real 8-vector adversarial VMM-escape proof suite.

use anyhow::Result;
use clap::Parser;
use vise_jailer::escape_suite::run_escape_suite;

#[derive(Parser)]
#[command(
    name = "vise-escape-suite",
    about = "Execute 8 real adversarial VMM-escape syscalls inside VISE's live kernel sandbox"
)]
struct Cli {
    /// Emit machine-readable JSON
    #[arg(long, default_value_t = false)]
    json: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let report = run_escape_suite()?;

    if cli.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "VISE 8-Vector Kernel Escape Suite | Linux {} ({}) | Landlock ABI v{}",
            report.kernel_release, report.arch, report.landlock_abi
        );
        println!("================================================================================");
        for v in &report.vectors {
            let status = if v.neutralized { "NEUTRALIZED" } else { "BREACH" };
            println!(
                "[{:>11}] #{:02} {:<28} | {:<32} | setup {:>4} us | {}",
                status, v.id, v.name, v.syscall, v.jail_setup_us, v.observed
            );
        }
        println!("================================================================================");
        println!(
            "RESULT: {}/{} vectors neutralized | avg jail setup: {} us | max: {} us",
            report.neutralized_count,
            report.total_vectors,
            report.avg_jail_setup_us,
            report.max_jail_setup_us
        );
    }

    if !report.all_neutralized {
        std::process::exit(1);
    }
    Ok(())
}
