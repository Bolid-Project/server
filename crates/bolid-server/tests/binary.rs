//! Runs the `bolid` binary end to end: configuration loading, listening,
//! serving the storage root and graceful shutdown on SIGTERM.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const BOLID: &str = env!("CARGO_BIN_EXE_bolid");

/// A file in a fresh directory under Cargo's per-test scratch space.
fn scratch_file(test: &str, name: &str, contents: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(test);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, contents).unwrap();
    path
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn bolid(args: &[&str]) -> Command {
    let mut cmd = Command::new(BOLID);
    cmd.args(args)
        .env_remove("BOLID_CONFIG")
        .env_remove("BOLID_BIND")
        .env_remove("BOLID_BASE_URL")
        .env_remove("BOLID_LOG")
        .env_remove("BOLID_LOG_FORMAT")
        .env_remove("BOLID_STORAGE_ROOT")
        .env_remove("BOLID_OWNER");
    cmd
}

fn get_root(port: u16) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response)
}

/// Kills the server if the test fails while it is still running.
struct Server(Option<Child>);

impl Server {
    fn child(&mut self) -> &mut Child {
        self.0.as_mut().unwrap()
    }

    fn into_output(mut self) -> Output {
        self.0.take().unwrap().wait_with_output().unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn fails_with(output: &Output, message: &str) {
    assert!(!output.status.success(), "expected failure, got {output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(message), "stderr: {stderr}");
}

#[cfg(unix)]
#[test]
fn serves_root_from_config_file_and_stops_on_sigterm() {
    let port = free_port();
    let storage = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("serves_root/pod");
    let _ = std::fs::remove_dir_all(&storage);
    // The file sets the bind address, base URL and storage; the flag overrides the log filter.
    let config = scratch_file(
        "serves_root",
        "bolid.toml",
        &format!(
            "[server]\nbind = \"127.0.0.1:{port}\"\nbase_url = \"http://pod.test\"\n\n\
             [storage]\nroot = {storage:?}\n\n\
             [access]\nowner = \"https://alice.example/profile#me\"\n\n\
             [log]\nfilter = \"warn\"\n"
        ),
    );
    let mut server = Server(Some(
        bolid(&[
            "--config",
            config.to_str().unwrap(),
            "--log",
            "info",
            "--log-format",
            "json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap(),
    ));

    let deadline = Instant::now() + Duration::from_secs(30);
    let response = loop {
        match get_root(port) {
            Ok(response) => break response,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => panic!("bolid never answered on port {port}: {e}"),
        }
    };
    // The pod belongs to its owner: an anonymous request must authenticate.
    // The base URL from the file is normalized to end with a slash.
    assert!(response.starts_with("HTTP/1.1 401"), "{response}");
    assert!(
        response.contains("DPoP realm=\"http://pod.test/\""),
        "{response}"
    );
    assert!(storage.join(".acl").is_file(), "the root ACL was written");

    let status = Command::new("kill")
        .args(["-TERM", &server.child().id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    let deadline = Instant::now() + Duration::from_secs(10);
    while server.child().try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < deadline,
            "bolid did not stop within 10s of SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let output = server.into_output();
    assert!(output.status.success(), "{output:?}");

    // JSON log lines, at the `info` level the flag asked for.
    let messages: Vec<String> = BufReader::new(&output.stdout[..])
        .lines()
        .map(Result::unwrap)
        .filter(|line| line.starts_with('{'))
        .collect();
    let all = messages.join("\n");
    for expected in [
        "created the root ACL",
        "bolid listening",
        "shutdown signal received",
        "bolid stopped",
    ] {
        assert!(
            all.contains(expected),
            "missing {expected:?} in logs:\n{all}"
        );
    }
}

#[test]
fn missing_config_file_is_an_error() {
    let output = bolid(&["--config", "/nonexistent/bolid.toml"])
        .output()
        .unwrap();
    fails_with(&output, "cannot read config file /nonexistent/bolid.toml");
}

#[test]
fn invalid_config_file_is_an_error() {
    let config = scratch_file("invalid_config", "bolid.toml", "[server]\nport = 3000\n");
    let output = bolid(&["--config", config.to_str().unwrap()])
        .output()
        .unwrap();
    fails_with(&output, "invalid config file");
}

#[test]
fn invalid_log_filter_is_an_error() {
    let output = bolid(&["--log", "bolid=nope"]).output().unwrap();
    fails_with(&output, "error parsing level filter");
}

#[test]
fn address_in_use_is_an_error() {
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let bind = taken.local_addr().unwrap().to_string();
    let storage = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("address_in_use/pod");
    let output = bolid(&[
        "--bind",
        &bind,
        "--log",
        "off",
        "--storage-root",
        storage.to_str().unwrap(),
    ])
    .output()
    .unwrap();
    fails_with(&output, &format!("cannot listen on {bind}"));
}
