//! V5: find injected secret values in files the Daemon wrote.

use std::fs;
use std::path::{Path, PathBuf};

/// Every regular file under `dir` (recursive, symlinks not followed) that
/// contains one of `needles`, with the needle found.
pub fn find(dir: &Path, needles: &[&str]) -> Vec<(PathBuf, String)> {
    let mut hits = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let Ok(t) = e.file_type() else { continue };
            if t.is_dir() {
                stack.push(e.path());
            } else if t.is_file() {
                let bytes = fs::read(e.path()).unwrap_or_default();
                for n in needles {
                    if contains(&bytes, n.as_bytes()) {
                        hits.push((e.path(), (*n).to_owned()));
                    }
                }
            }
        }
    }
    hits
}

/// Count of regular files under `dir` (to show a scan saw something).
pub fn count(dir: &Path) -> usize {
    let mut n = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            match e.file_type() {
                Ok(t) if t.is_dir() => stack.push(e.path()),
                Ok(t) if t.is_file() => n += 1,
                _ => {}
            }
        }
    }
    n
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}
