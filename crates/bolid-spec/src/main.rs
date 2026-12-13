//! `bolid-spec`: tracks Bolid's coverage of the Solid specifications.
//!
//! - `extract` reads a spec's HTML+RDFa and writes its requirements as Turtle.
//! - `check` joins requirements, `spec/status.ttl` and a Conformance Test
//!   Harness report, prints a Markdown summary and fails on regressions.

mod check;
mod extract;
mod rdf;

use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use bolid_vocab::spec;
use clap::{Parser, Subcommand};
use oxrdf::Graph;

#[derive(Debug, Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Extract requirements from a spec's HTML+RDFa into Turtle.
    Extract {
        /// The spec's HTML file.
        #[arg(long)]
        input: PathBuf,
        /// IRI the spec is published at, e.g. https://solidproject.org/TR/protocol.
        #[arg(long)]
        base: String,
        /// Output Turtle file. Defaults to stdout.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Check implementation status and test results; exit 1 on regressions.
    Check {
        /// Extracted requirement files (Turtle).
        #[arg(long = "requirements", num_args = 1..)]
        requirements: Vec<PathBuf>,
        /// Implementation status file.
        #[arg(long, default_value = "spec/status.ttl")]
        status: PathBuf,
        /// Conformance Test Harness report.ttl. Missing file = harness produced no report.
        #[arg(long)]
        report: Option<PathBuf>,
        /// Test case IRIs that must pass, one per line (`#` comments allowed).
        #[arg(long, default_value = "conformance/expected-pass.txt")]
        expected_pass: PathBuf,
        /// Also append the Markdown summary to this file (e.g. $GITHUB_STEP_SUMMARY).
        #[arg(long)]
        summary: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Command::Extract {
            input,
            base,
            output,
        } => {
            let html = std::fs::read_to_string(&input)
                .with_context(|| format!("cannot read {}", input.display()))?;
            let requirements = extract::extract(&html, &base)?;
            let triples = extract::to_triples(&base, &requirements)?;
            let prefixes = [("spec", spec::NS), ("req", &*format!("{base}#"))];
            match output {
                Some(path) => {
                    let file = std::fs::File::create(&path)
                        .with_context(|| format!("cannot create {}", path.display()))?;
                    rdf::write_turtle(std::io::BufWriter::new(file), &prefixes, &triples)?
                        .flush()?;
                }
                None => {
                    rdf::write_turtle(std::io::stdout().lock(), &prefixes, &triples)?.flush()?;
                }
            }
            eprintln!(
                "extracted {} requirements from {}",
                requirements.len(),
                input.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::Check {
            requirements,
            status,
            report,
            expected_pass,
            summary,
        } => {
            let requirements = if requirements.is_empty() {
                None
            } else {
                let mut graph = Graph::new();
                for path in &requirements {
                    graph.extend(&rdf::read_turtle(path)?);
                }
                Some(graph)
            };
            let report = match report {
                Some(path) if path.exists() => Some(rdf::read_turtle(&path)?),
                _ => None,
            };
            let inputs = check::Inputs {
                requirements,
                status: rdf::read_turtle(&status)?,
                report,
                expected_pass: read_list(&expected_pass)?,
            };
            let result = check::check(&inputs);
            println!("{}", result.summary);
            if let Some(path) = summary {
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .and_then(|mut f| f.write_all(result.summary.as_bytes()))
                    .with_context(|| format!("cannot write {}", path.display()))?;
            }
            for e in &result.errors {
                eprintln!("error: {e}");
            }
            Ok(if result.errors.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
    }
}

fn read_list(path: &std::path::Path) -> Result<BTreeSet<String>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect())
}
