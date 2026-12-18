mod cli;
mod config;
mod discovery;
mod model;
mod net;
mod output;
mod ports;
mod probes;
mod scan;
mod service;
mod target;
mod util;

use anyhow::Result;
use clap::Parser;
use std::time::Instant;

#[tokio::main]
async fn main() -> Result<()> {
    let args = cli::normalize_args()?;
    let cli = cli::Cli::parse_from(args);
    let config = config::Config::from_cli(cli)?;

    let started = Instant::now();
    let report = scan::run(&config).await?;
    output::print_results(&config, &report, started)?;
    Ok(())
}
