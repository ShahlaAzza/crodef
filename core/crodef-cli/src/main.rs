use clap::Parser;
use tracing_subscriber::EnvFilter;

use crodef_cli::commands::{run_cli, Cli};

#[tokio::main]
async fn main() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();

    let cli = Cli::parse();
    if let Err(err) = run_cli(cli).await {
        eprintln!("Error: {err}");
        std::process::exit(1);
    }
}
