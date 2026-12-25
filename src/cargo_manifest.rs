//! Pure-`std` `Cargo.toml` `package.build` custom build-script path parser.
//!
//! First principles: Cargo packages can declare a custom build script via
//! `[package] build = "..."`, `package.build = "..."`, or inline
//! `package = { ..., build = "..." }` (instead of default `build.rs`). Any custom
//! build script can emit `cargo:rustc-cfg` flags that alter `#[cfg]` compilation
//! and must enter `ProofKey(F)`.

/// Stateless parser extracting `package.build = "<path>"` from `Cargo.toml` bytes.
pub struct CargoManifestParser;

impl CargoManifestParser {
    /// Parse `package.build = "<path>"` from a `Cargo.toml` byte slice.
    ///
    /// Supports `[package]\nbuild = "..."`, single-quoted literal strings `'...'`,
    /// top-level `package.build = "..."`, and inline `package = { ..., build = "..." }`.
    /// Ignores boolean `build = false` / `build = true` and unrelated tables.
    pub fn parse_package_build(cargo_toml: &[u8]) -> Option<String> {
        let text = std::str::from_utf8(cargo_toml).ok()?;
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut section = String::new();
        let mut multiline: Option<&'static str> = None;
        let mut found: Option<String> = None;

        for raw_line in text.lines() {
            if let Some(delim) = multiline {
                if ends_multiline(raw_line, delim) {
                    multiline = None;
                }
                continue;
            }
            let cleaned = strip_toml_comment(raw_line).trim();
            if cleaned.is_empty() {
                continue;
            }
            if let Some(delim) = starts_unclosed_multiline(cleaned) {
                multiline = Some(delim);
                continue;
            }
            if cleaned.starts_with("[[") {
                section = "[[".to_string();
                continue;
            }
            if let Some(rest) = cleaned.strip_prefix('[') {
                if let Some(inner) = rest.strip_suffix(']') {
                    section = inner.trim().to_string();
                }
                continue;
            }
            let Some((raw_key, raw_val)) = cleaned.split_once('=') else {
                continue;
            };
            let key = raw_key.trim();
            let val = raw_val.trim();
            if (section == "package" && key == "build")
                || (section.is_empty() && key == "package.build")
            {
                found = parse_toml_string(val);
            } else if section.is_empty() && key == "package" && val.starts_with('{') {
                if let Some(inline) = extract_inline_table_build(val) {
                    found = Some(inline);
                }
            }
        }
        found
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let (mut in_d, mut in_s, mut esc) = (false, false, false);
    for (idx, b) in line.bytes().enumerate() {
        if in_d {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_d = false;
            }
        } else if in_s {
            if b == b'\'' {
                in_s = false;
            }
        } else if b == b'"' {
            in_d = true;
        } else if b == b'\'' {
            in_s = true;
        } else if b == b'#' {
            return &line[..idx];
        }
    }
    line
}

fn starts_unclosed_multiline(line: &str) -> Option<&'static str> {
    let v = line.split_once('=')?.1.trim();
    ["\"\"\"", "'''"].into_iter().find(|&d| {
        v.strip_prefix(d)
            .is_some_and(|rest| !ends_multiline(rest, d))
    })
}

fn ends_multiline(line: &str, delim: &str) -> bool {
    if delim == "'''" {
        return line.contains("'''");
    }
    let bytes = line.as_bytes();
    let (mut i, mut esc) = (0, false);
    while i < bytes.len() {
        if esc {
            esc = false;
        } else if bytes[i] == b'\\' {
            esc = true;
        } else if bytes[i..].starts_with(b"\"\"\"") {
            return true;
        }
        i += 1;
    }
    false
}

fn parse_toml_string(val: &str) -> Option<String> {
    let v = val.trim();
    if let Some(rest) = v.strip_prefix('\'') {
        let end = rest.find('\'')?;
        return rest[end + 1..]
            .trim()
            .is_empty()
            .then(|| rest[..end].to_string());
    }
    let mut out = String::new();
    let mut chars = v.strip_prefix('"')?.chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            return chars.as_str().trim().is_empty().then_some(out);
        }
        out.push(if c == '\\' {
            match chars.next()? {
                '"' => '"',
                '\\' => '\\',
                '/' => '/',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                other => other,
            }
        } else {
            c
        });
    }
    None
}

fn extract_inline_table_build(val: &str) -> Option<String> {
    let inner = val.trim().strip_prefix('{')?.strip_suffix('}')?;
    let (mut start, mut in_d, mut in_s, mut esc) = (0, false, false, false);
    let check = |seg: &str| {
        let (k, v) = seg.split_once('=')?;
        (k.trim() == "build")
            .then(|| parse_toml_string(v))
            .flatten()
    };
    for (idx, b) in inner.bytes().enumerate() {
        if in_d {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_d = false;
            }
        } else if in_s {
            if b == b'\'' {
                in_s = false;
            }
        } else if b == b'"' {
            in_d = true;
        } else if b == b'\'' {
            in_s = true;
        } else if b == b',' {
            if let Some(found) = check(&inner[start..idx]) {
                return Some(found);
            }
            start = idx + 1;
        }
    }
    check(&inner[start..])
}
