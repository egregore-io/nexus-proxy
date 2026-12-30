//! Runs the generic program-level tests (startup, TLS, connection limits)
//! against this proxy binary.

use std::path::Path;
use std::process::Command;

type Cases = (&'static str, &'static str, usize);

// The standalone Node harness in test/two-versions.mjs listens on a Unix domain socket
// (`d.sock`); keep those four socket-driven cases Unix-only until the fixture uses named pipes.
#[cfg(unix)]
const GENERIC: [Cases; 5] = [
    ("cli-help", "", 2),
    ("process-tls", "", 4),
    ("proxy-process", "^standalone entry", 1),
    ("program-start", "", 2),
    ("connection-limits", "", 7),
];

#[cfg(not(unix))]
const GENERIC: [Cases; 1] = [("cli-help", "", 2)];

fn run_all(cases: &[Cases], program: &Path) {
    let bad: Vec<_> = cases.iter().filter(|case| !run_cases(case, program)).map(|(file, ..)| *file).collect();
    assert!(bad.is_empty(), "not all cases pass in {bad:?}");
}

fn run_cases((file, pattern, count): &Cases, program: &Path) -> bool {
    let mut node = Command::new("node");
    if !pattern.is_empty() {
        node.args(["--test-name-pattern", pattern]);
    }
    node.args(["--test", "--test-concurrency=1", "--test-timeout=120000", "--test-reporter=tap"])
        .arg(format!("test/{file}.test.mjs"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", env!("CARGO_TARGET_TMPDIR"))
        .env("NEXUS_PROXY_MEASURE", "1")
        .env("NEXUS_PROXY_TEST_PROGRAM", program);
    #[cfg(windows)]
    for key in [
        "SystemRoot",
        "SYSTEMDRIVE",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "TEMP",
        "TMP",
        "USERPROFILE",
    ] {
        if let Some(val) = std::env::var_os(key) {
            node.env(key, val);
        }
    }
    let output = node.output().expect("node starts");
    let report = String::from_utf8_lossy(&output.stdout);
    println!("{report}{}", String::from_utf8_lossy(&output.stderr));
    output.status.success() && report.lines().any(|line| line == format!("# pass {count}"))
}

fn program() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_nexus-proxy"))
}

#[test]
fn generic_program_cases_pass() {
    println!("size of the program: {} bytes", program().metadata().expect("the program exists").len());
    run_all(&GENERIC, program());
}
