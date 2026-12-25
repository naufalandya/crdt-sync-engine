//! Architecture and clean-code boundary verification tests for `crdt-sync-engine`.
//!
//! Enforces:
//! - Zero `unsafe` code and zero external runtime dependencies.
//! - Zero `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, or `unimplemented!()` in
//!   non-test production source code (`src/`).
//! - Strict acyclic layering between pure domain primitives (`hlc`, `merkle`),
//!   algebraic CRDT core (`crdt`), deterministic simulation (`gossip`), and CLI (`main`).

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_source(rel_path: &str) -> Result<String, Box<dyn Error>> {
    let path = manifest_dir().join(rel_path);
    Ok(fs::read_to_string(path)?)
}

/// Strips `#[cfg(test)]` trailing modules, comments, and string literal bodies
/// so static architecture checks inspect only executable production code.
fn production_code_only(source: &str) -> String {
    let mut non_test = String::with_capacity(source.len());
    for line in source.lines() {
        if line.trim_start().starts_with("#[cfg(test)]") {
            break;
        }
        non_test.push_str(line);
        non_test.push('\n');
    }

    let bytes = non_test.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        // Line comment: // ...
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment: /* ... */ (supports nesting)
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }
        // Raw string literal: r#"..."# or r"..."
        if bytes[i] == b'r'
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
            && let Some(end_idx) = scan_raw_string(bytes, i)
        {
            out.push_str("\"\"");
            i = end_idx;
            continue;
        }
        // Regular string literal: "..."
        if bytes[i] == b'"' {
            i += 1;
            while i < len {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push_str("\"\"");
            continue;
        }
        // Char literal: 'a' or '\'' (avoid stripping lifetime annotations like `'a`)
        if bytes[i] == b'\''
            && let Some(end_idx) = scan_char_literal(bytes, i)
        {
            out.push_str("''");
            i = end_idx;
            continue;
        }

        if let Some(ch) = non_test[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn scan_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    let mut j = start + 1;
    let mut hashes = 0usize;
    while j < bytes.len() && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if j >= bytes.len() || bytes[j] != b'"' {
        return None;
    }
    j += 1;
    while j < bytes.len() {
        if bytes[j] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && j + 1 + matched < bytes.len() {
                if bytes[j + 1 + matched] == b'#' {
                    matched += 1;
                } else {
                    break;
                }
            }
            if matched == hashes {
                return Some(j + 1 + hashes);
            }
        }
        j += 1;
    }
    Some(bytes.len())
}

fn scan_char_literal(bytes: &[u8], start: usize) -> Option<usize> {
    if start + 2 >= bytes.len() {
        return None;
    }
    if bytes[start + 1] == b'\\' {
        let mut j = start + 3;
        while j < bytes.len() && j <= start + 8 {
            if bytes[j] == b'\'' {
                return Some(j + 1);
            }
            j += 1;
        }
        None
    } else if bytes[start + 2] == b'\'' {
        Some(start + 3)
    } else {
        None
    }
}

fn contains_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let word_len = word.len();
    for (idx, _) in haystack.match_indices(word) {
        let before_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
        let after_idx = idx + word_len;
        let after_ok = after_idx == bytes.len() || !is_ident_byte(bytes[after_idx]);
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

fn collect_src_files(dir: &Path) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            files.extend(collect_src_files(&path)?);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

#[test]
fn crate_forbids_unsafe_and_has_zero_external_dependencies() -> Result<(), Box<dyn Error>> {
    let cargo_toml = read_source("Cargo.toml")?;
    assert!(
        cargo_toml.contains("unsafe_code = \"forbid\""),
        "Cargo.toml must enforce unsafe_code = \"forbid\""
    );

    let mut in_deps = false;
    let mut dep_entries = Vec::new();
    for line in cargo_toml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_deps = trimmed == "[dependencies]";
            continue;
        }
        if in_deps && !trimmed.is_empty() && !trimmed.starts_with('#') {
            dep_entries.push(trimmed.to_string());
        }
    }
    assert!(
        dep_entries.is_empty(),
        "expected zero external dependencies in [dependencies], found: {dep_entries:?}"
    );
    Ok(())
}

#[test]
fn production_sources_contain_no_unsafe_or_panic_primitives() -> Result<(), Box<dyn Error>> {
    let src_files = collect_src_files(&manifest_dir().join("src"))?;
    assert!(!src_files.is_empty(), "src/ must contain Rust source files");

    let forbidden_tokens = [
        ".unwrap(",
        ".expect(",
        "panic!(",
        "todo!(",
        "unimplemented!(",
    ];

    for path in src_files {
        let raw = fs::read_to_string(&path)?;
        let code = production_code_only(&raw);

        assert!(
            !contains_word(&code, "unsafe"),
            "forbidden `unsafe` keyword found in {}",
            path.display()
        );

        for token in forbidden_tokens {
            assert!(
                !code.contains(token),
                "forbidden `{token}` found in production code of {}",
                path.display()
            );
        }
    }
    Ok(())
}

#[test]
fn module_layer_boundaries_are_strictly_enforced() -> Result<(), Box<dyn Error>> {
    let io_and_cli_tokens = [
        "std::fs",
        "std::env",
        "std::process",
        "std::net",
        "std::time",
        "println!(",
        "eprintln!(",
    ];

    // Layer 0: pure primitives (`hlc`, `merkle`) must not depend on higher crate layers or I/O.
    for rel in ["src/hlc.rs", "src/merkle.rs"] {
        let code = production_code_only(&read_source(rel)?);
        for forbidden in ["crate::crdt", "crate::gossip"]
            .into_iter()
            .chain(io_and_cli_tokens)
        {
            assert!(
                !code.contains(forbidden),
                "Layer 0 module {rel} must not reference `{forbidden}`"
            );
        }
    }

    // Layer 1: pure CRDT algebra (`crdt`) may use `hlc` & `merkle`, never `gossip` or I/O.
    let crdt_code = production_code_only(&read_source("src/crdt.rs")?);
    for forbidden in ["crate::gossip"].into_iter().chain(io_and_cli_tokens) {
        assert!(
            !crdt_code.contains(forbidden),
            "Layer 1 module src/crdt.rs must not reference `{forbidden}`"
        );
    }

    // Layer 2: deterministic simulation (`gossip`) must stay pure in-memory (no fs/env/stdio/time).
    let gossip_code = production_code_only(&read_source("src/gossip.rs")?);
    for forbidden in io_and_cli_tokens {
        assert!(
            !gossip_code.contains(forbidden),
            "Layer 2 module src/gossip.rs must not reference `{forbidden}` (keep I/O in src/main.rs)"
        );
    }

    Ok(())
}
