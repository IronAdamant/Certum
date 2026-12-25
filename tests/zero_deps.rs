//! Enforces Certum's hard zero-external-dependency and `#![forbid(unsafe_code)]` invariants.

use std::fs;
use std::path::Path;

fn section(toml: &str, name: &str) -> Vec<String> {
    let header = format!("[{name}]");
    let mut inside = false;
    let mut lines = Vec::new();
    for line in toml.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            inside = t == header;
            continue;
        }
        if inside && !t.is_empty() && !t.starts_with('#') {
            lines.push(t.to_string());
        }
    }
    lines
}

#[test]
fn cargo_toml_has_zero_dependencies() {
    let toml = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    for name in ["dependencies", "dev-dependencies", "build-dependencies"] {
        assert!(
            section(&toml, name).is_empty(),
            "[{name}] must stay empty: {:?}",
            section(&toml, name)
        );
    }
    assert!(
        !toml.contains("[target."),
        "target-specific dependencies are forbidden"
    );
}

#[test]
fn cargo_lock_contains_strictly_one_package() {
    let lock = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.lock")).unwrap();
    assert_eq!(
        lock.matches("[[package]]").count(),
        1,
        "Cargo.lock must contain strictly 1 package (certum)"
    );
    assert!(lock.contains("name = \"certum\""));
}

#[test]
fn release_profile_strips_debug_info() {
    let toml = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    let release = section(&toml, "profile.release");
    assert!(
        release.contains(&"debug = false".to_string()),
        "{release:?}"
    );
    assert!(
        release.contains(&"strip = \"debuginfo\"".to_string()),
        "{release:?}"
    );
}

#[test]
fn crate_roots_forbid_unsafe_code() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for rel in ["src/lib.rs", "src/main.rs", "src/bin/certum-mcp.rs"] {
        let content = fs::read_to_string(root.join(rel)).unwrap();
        assert!(
            content.contains("#![forbid(unsafe_code)]"),
            "{rel} must enforce #![forbid(unsafe_code)]"
        );
    }
}
