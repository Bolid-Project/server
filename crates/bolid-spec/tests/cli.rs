//! Runs the `bolid-spec` binary the way CI and `spec/update-requirements.sh` do.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_bolid-spec");
const BASE: &str = "https://solidproject.org/TR/protocol";

fn fixture(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
        .to_str()
        .unwrap()
        .to_owned()
}

/// A fresh, empty directory under Cargo's per-test scratch space.
fn scratch_dir(test: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("bolid-spec-cli")
        .join(test);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// `check` with the fixture requirements and report, and the given status file.
fn check(status: &str, extra: &[&str]) -> Output {
    let (requirements, status, report, expected) = (
        fixture("requirements.ttl"),
        fixture(status),
        fixture("report.ttl"),
        fixture("expected-pass-none.txt"),
    );
    let mut args = vec![
        "check",
        "--requirements",
        &requirements,
        "--status",
        &status,
        "--report",
        &report,
        "--expected-pass",
        &expected,
    ];
    args.extend_from_slice(extra);
    run(&args)
}

#[test]
fn extract_writes_turtle_to_stdout() {
    let output = run(&["extract", "--input", &fixture("spec.html"), "--base", BASE]);
    assert!(output.status.success(), "{}", stderr(&output));
    let turtle = stdout(&output);
    assert!(turtle.contains("@prefix req: <https://solidproject.org/TR/protocol#>"));
    assert!(
        turtle.contains("<https://solidproject.org/TR/protocol> spec:requirement req:server-http")
    );
    assert!(turtle.contains("\"Clients SHOULD NOT do X.\""));
    assert!(stderr(&output).contains("extracted 2 requirements"));
}

#[test]
fn extract_writes_a_file_that_check_reads_back() {
    let dir = scratch_dir("extract_to_file");
    let requirements = dir.join("protocol.ttl");
    let output = run(&[
        "extract",
        "--input",
        &fixture("spec.html"),
        "--base",
        BASE,
        "--output",
        requirements.to_str().unwrap(),
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).is_empty());

    let status = dir.join("status.ttl");
    std::fs::write(
        &status,
        "@prefix bolid: <https://github.com/Bolid-Project/server/ns#> .\n\
         <https://solidproject.org/TR/protocol#server-http> bolid:status bolid:Planned .\n",
    )
    .unwrap();
    let output = run(&[
        "check",
        "--requirements",
        requirements.to_str().unwrap(),
        "--status",
        status.to_str().unwrap(),
        "--expected-pass",
        &fixture("expected-pass-none.txt"),
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    // One MUST and one SHOULD NOT requirement, both planned.
    let summary = stdout(&output);
    assert!(
        summary.contains("| https://solidproject.org/TR/protocol | MUST | 0 | 1 | 0 |"),
        "{summary}"
    );
    assert!(
        summary.contains("The harness produced no report"),
        "{summary}"
    );
}

#[test]
fn extract_fails_on_a_missing_input() {
    let output = run(&[
        "extract",
        "--input",
        "/nonexistent/spec.html",
        "--base",
        BASE,
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("cannot read /nonexistent/spec.html"));
}

#[test]
fn check_passes_and_lists_new_passes() {
    let output = check("status.ttl", &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let summary = stdout(&output);
    assert!(summary.contains("### Newly passing"), "{summary}");
    assert!(summary.contains("#read-method-support"), "{summary}");
}

#[test]
fn check_exits_1_when_an_implemented_requirement_fails_its_test() {
    let output = check("status-cors-implemented.ttl", &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains(
            "error: https://solidproject.org/TR/protocol#server-cors is marked implemented"
        )
    );
}

#[test]
fn check_appends_the_summary_to_a_file() {
    let dir = scratch_dir("summary");
    let summary = dir.join("summary.md");
    std::fs::write(&summary, "previous step\n").unwrap();
    let output = check("status.ttl", &["--summary", summary.to_str().unwrap()]);
    assert!(output.status.success(), "{}", stderr(&output));
    let written = std::fs::read_to_string(&summary).unwrap();
    assert!(
        written.starts_with("previous step\n## Solid conformance"),
        "{written}"
    );
}

#[test]
fn check_treats_a_missing_report_as_no_report() {
    let output = run(&[
        "check",
        "--status",
        &fixture("status.ttl"),
        "--report",
        "/nonexistent/report.ttl",
        "--expected-pass",
        &fixture("expected-pass-none.txt"),
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("The harness produced no report"));
}

#[test]
fn check_exits_2_on_unreadable_inputs() {
    let output = check("does-not-exist.ttl", &[]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("cannot open"));

    let output = run(&[
        "check",
        "--status",
        &fixture("status.ttl"),
        "--expected-pass",
        "/nonexistent/expected-pass.txt",
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("cannot read /nonexistent/expected-pass.txt"));
}

#[test]
fn check_exits_2_on_invalid_turtle() {
    let output = check("spec.html", &[]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("invalid Turtle in"),
        "{}",
        stderr(&output)
    );
}
