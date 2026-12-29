//! An error may only be ignored where a comment says why. The JavaScript
//! version has the same rule for empty catch blocks.

use std::path::Path;

fn files(folder: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(folder).expect("the sources are there") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            files(&path, out);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            out.push(path);
        }
    }
}

fn ignores_an_error(line: &str) -> bool {
    let line = line.trim();
    line.starts_with("let _ =") || line.starts_with("_ = ") || line.ends_with(".ok();") || line.contains("Err(_) => {}")
}

fn unexplained(source: &str) -> Vec<usize> {
    let lines: Vec<&str> = source.lines().collect();
    let explained = |index: usize| {
        lines[index].contains("//") || index > 0 && lines[index - 1].trim_start().starts_with("//")
    };
    (0..lines.len()).filter(|index| ignores_an_error(lines[*index]) && !explained(*index)).map(|index| index + 1).collect()
}

#[test]
fn no_error_is_ignored_without_a_reason() {
    let mut sources = Vec::new();
    files(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut sources);
    assert!(sources.len() > 10);
    let found: Vec<String> = sources
        .iter()
        .flat_map(|path| {
            let source = std::fs::read_to_string(path).expect("a source can be read");
            unexplained(&source).into_iter().map(move |line| format!("{}:{line}", path.display()))
        })
        .collect();
    assert!(found.is_empty(), "ignored without a reason: {found:#?}");
}

#[test]
fn the_check_finds_what_it_looks_for() {
    assert_eq!(unexplained("a();\nlet _ = b();\nc().ok();\nErr(_) => {}\n"), [2, 3, 4]);
    assert!(unexplained("// because\nlet _ = b();\nc().ok(); // because\n").is_empty());
}
