//! Pure-`std` Rust lexer and iterative balanced token-tree parser.
//!
//! First principles:
//! 1. Proof-key hashing and contract extraction must strip comments and
//!    insignificant whitespace while faithfully handling Rust strings, raw
//!    strings (`r###"..."###`), byte/C strings, chars vs. lifetimes, and nested
//!    `/* /* */ */` block comments.
//! 2. Pathological syntax (unterminated comments/strings, deep delimiter nesting)
//!    must never panic, hang, or overflow the stack (`MAX_TREE_DEPTH = 128`).

use crate::velum::crypto::Sha256;

/// Strip a leading Rust raw-identifier prefix (`r#foo` -> `foo`).
pub fn strip_raw_ident(ident: &str) -> &str {
    ident.strip_prefix("r#").unwrap_or(ident)
}

/// Normalize a `::`-separated Rust path by stripping leading `r#` on every segment.
pub fn normalize_raw_path(path: &str) -> String {
    if !path.contains("r#") {
        return path.to_string();
    }
    path.split("::")
        .map(strip_raw_ident)
        .collect::<Vec<_>>()
        .join("::")
}

/// Depth ceiling for nested `TokenTree::Group` nodes so parsing & `Drop` stay `O(1)` stack.
pub const MAX_TREE_DEPTH: usize = 128;

/// Balanced delimiter kind for [`TokenTree::Group`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delim {
    Paren,
    Bracket,
    Brace,
}

impl Delim {
    pub fn open_str(self) -> &'static str {
        match self {
            Delim::Paren => "(",
            Delim::Bracket => "[",
            Delim::Brace => "{",
        }
    }

    pub fn close_str(self) -> &'static str {
        match self {
            Delim::Paren => ")",
            Delim::Bracket => "]",
            Delim::Brace => "}",
        }
    }
}

/// Lexical category of a Rust token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    Ident,
    Lifetime,
    Literal,
    Punct,
}

/// Single Rust token with 1-indexed `(line, col)` source coordinates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub text: String,
    pub line: usize,
    pub col: usize,
}

/// Depth-capped Rust token tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenTree {
    Leaf(Token),
    Group {
        delim: Delim,
        tokens: Vec<TokenTree>,
        line: usize,
        col: usize,
    },
}

impl TokenTree {
    pub fn line(&self) -> usize {
        match self {
            TokenTree::Leaf(t) => t.line,
            TokenTree::Group { line, .. } => *line,
        }
    }

    pub fn is_ident(&self, expected: &str) -> bool {
        self.ident_str() == Some(expected)
    }

    pub fn is_punct(&self, expected: &str) -> bool {
        matches!(self, TokenTree::Leaf(t) if t.kind == TokenKind::Punct && t.text == expected)
    }

    pub fn ident_str(&self) -> Option<&str> {
        match self {
            TokenTree::Leaf(t) if t.kind == TokenKind::Ident => Some(t.text.as_str()),
            _ => None,
        }
    }
}

/// Pure-`std` Rust lexer stripping comments and whitespace while tracking lines.
pub struct RustLexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
}

impl<'a> RustLexer<'a> {
    pub fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    /// Tokenize `src` into balanced [`TokenTree`] nodes using an iterative stack.
    pub fn parse_trees(src: &str) -> Vec<TokenTree> {
        build_token_trees(RustLexer::new(src).tokenize())
    }

    /// Flatten token trees iteratively into canonical token strings.
    pub fn canonicalize_trees(trees: &[TokenTree]) -> Vec<String> {
        enum Frame<'b> {
            Slice(&'b [TokenTree], usize),
            Close(&'static str),
        }
        let mut out = Vec::new();
        let mut stack = vec![Frame::Slice(trees, 0)];
        while let Some(top) = stack.pop() {
            match top {
                Frame::Close(s) => out.push(s.to_string()),
                Frame::Slice(slice, idx) if idx < slice.len() => {
                    if idx + 1 < slice.len() {
                        stack.push(Frame::Slice(slice, idx + 1));
                    }
                    match &slice[idx] {
                        TokenTree::Leaf(t) => out.push(t.text.clone()),
                        TokenTree::Group { delim, tokens, .. } => {
                            out.push(delim.open_str().to_string());
                            stack.push(Frame::Close(delim.close_str()));
                            if !tokens.is_empty() {
                                stack.push(Frame::Slice(tokens, 0));
                            }
                        }
                    }
                }
                Frame::Slice(_, _) => {}
            }
        }
        out
    }

    /// Format canonical tokens into a readable normalized single-line string.
    pub fn format_canonical(tokens: &[String]) -> String {
        let mut out = String::new();
        for (idx, tok) in tokens.iter().enumerate() {
            if idx > 0 && needs_space(&tokens[idx - 1], tok) {
                out.push(' ');
            }
            out.push_str(tok);
        }
        out
    }

    /// Feed canonical tokens into SHA-256 with length-prefixed framing so token
    /// boundaries can never collide.
    pub fn hash_canonical_tokens(hasher: &mut Sha256, tokens: &[String]) {
        hasher.update(&(tokens.len() as u64).to_le_bytes());
        for tok in tokens {
            hasher.update(&(tok.len() as u64).to_le_bytes());
            hasher.update(tok.as_bytes());
        }
    }

    /// Scan all tokens from `self.src`, stripping comments and whitespace.
    pub fn tokenize(&mut self) -> Vec<Token> {
        let mut out = Vec::new();
        while self.pos < self.bytes.len() {
            self.skip_ws_and_comments();
            if self.pos >= self.bytes.len() {
                break;
            }
            let (start, line, col) = (self.pos, self.line, self.col);
            let b = self.bytes[self.pos];
            let kind = if self.scan_raw_string().is_some() {
                TokenKind::Literal
            } else if b == b'"' || ((b == b'b' || b == b'c') && self.peek(1) == Some(b'"')) {
                if b != b'"' {
                    self.advance_byte();
                }
                self.scan_quoted_string();
                TokenKind::Literal
            } else if b == b'b' && self.peek(1) == Some(b'\'') && self.try_scan_char_after(1) {
                TokenKind::Literal
            } else if b == b'\'' {
                self.scan_char_or_lifetime()
            } else if b == b'r'
                && self.peek(1) == Some(b'#')
                && self.char_at(2).is_some_and(is_ident_start_char)
            {
                self.advance_byte();
                self.advance_byte();
                self.consume_ident_tail();
                TokenKind::Ident
            } else if self.char_at(0).is_some_and(is_ident_start_char) {
                self.consume_ident_tail();
                TokenKind::Ident
            } else if b.is_ascii_digit() {
                self.scan_number();
                TokenKind::Literal
            } else {
                self.scan_punct();
                TokenKind::Punct
            };
            if self.pos == start {
                self.advance_char();
            }
            out.push(Token {
                kind,
                text: self.src[start..self.pos].to_string(),
                line,
                col,
            });
        }
        out
    }

    fn peek(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn char_at(&self, byte_offset: usize) -> Option<char> {
        self.src.get(self.pos + byte_offset..)?.chars().next()
    }

    fn advance_byte(&mut self) {
        if self.pos < self.bytes.len() {
            if self.bytes[self.pos] == b'\n' {
                self.line += 1;
                self.col = 1;
            } else {
                self.col += 1;
            }
            self.pos += 1;
        }
    }

    fn advance_char(&mut self) {
        if let Some(ch) = self.src[self.pos..].chars().next() {
            if ch == '\n' {
                self.line += 1;
                self.col = 1;
            } else {
                self.col += 1;
            }
            self.pos += ch.len_utf8();
        }
    }

    fn skip_ws_and_comments(&mut self) {
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_whitespace() {
                self.advance_byte();
            } else if !b.is_ascii()
                && self
                    .char_at(0)
                    .is_some_and(|ch| ch == '\u{FEFF}' || ch.is_whitespace())
            {
                self.advance_char();
            } else if b == b'/' && self.peek(1) == Some(b'/') {
                self.advance_byte();
                self.advance_byte();
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.advance_char();
                }
            } else if b == b'/' && self.peek(1) == Some(b'*') {
                self.advance_byte();
                self.advance_byte();
                let mut depth = 1usize;
                while self.pos < self.bytes.len() && depth > 0 {
                    if self.bytes[self.pos] == b'/' && self.peek(1) == Some(b'*') {
                        depth += 1;
                        self.advance_byte();
                        self.advance_byte();
                    } else if self.bytes[self.pos] == b'*' && self.peek(1) == Some(b'/') {
                        depth -= 1;
                        self.advance_byte();
                        self.advance_byte();
                    } else {
                        self.advance_char();
                    }
                }
            } else {
                break;
            }
        }
    }

    fn scan_raw_string(&mut self) -> Option<usize> {
        let mut idx = self.pos;
        if matches!(self.bytes.get(idx), Some(b'b' | b'c')) {
            idx += 1;
        }
        if self.bytes.get(idx) != Some(&b'r') {
            return None;
        }
        idx += 1;
        let mut hashes = 0usize;
        while self.bytes.get(idx) == Some(&b'#') {
            hashes += 1;
            idx += 1;
        }
        if self.bytes.get(idx) != Some(&b'"') {
            return None;
        }
        while self.pos <= idx {
            self.advance_byte();
        }
        while self.pos < self.bytes.len() {
            if self.bytes[self.pos] == b'"' && (0..hashes).all(|k| self.peek(1 + k) == Some(b'#')) {
                for _ in 0..=hashes {
                    self.advance_byte();
                }
                return Some(self.pos);
            }
            self.advance_char();
        }
        Some(self.pos)
    }

    fn scan_quoted_string(&mut self) {
        self.advance_byte();
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'\\' => {
                    self.advance_byte();
                    self.advance_char();
                }
                b'"' => {
                    self.advance_byte();
                    return;
                }
                _ => self.advance_char(),
            }
        }
    }

    fn try_scan_char_after(&mut self, offset: usize) -> bool {
        let saved = (self.pos, self.line, self.col);
        for _ in 0..offset {
            self.advance_byte();
        }
        if self.scan_char_literal() {
            return true;
        }
        (self.pos, self.line, self.col) = saved;
        false
    }

    fn scan_char_literal(&mut self) -> bool {
        if self.bytes.get(self.pos) != Some(&b'\'') {
            return false;
        }
        let saved = (self.pos, self.line, self.col);
        self.advance_byte();
        if self.pos >= self.bytes.len() || self.bytes[self.pos] == b'\n' {
            (self.pos, self.line, self.col) = saved;
            return false;
        }
        if self.bytes[self.pos] == b'\\' {
            self.advance_byte();
            self.advance_char();
            for _ in 0..12 {
                if self.pos >= self.bytes.len() || self.bytes[self.pos] == b'\n' {
                    break;
                }
                if self.bytes[self.pos] == b'\'' {
                    self.advance_byte();
                    return true;
                }
                self.advance_char();
            }
        } else {
            self.advance_char();
            if self.bytes.get(self.pos) == Some(&b'\'') {
                self.advance_byte();
                return true;
            }
        }
        (self.pos, self.line, self.col) = saved;
        false
    }

    fn scan_char_or_lifetime(&mut self) -> TokenKind {
        if self.scan_char_literal() {
            return TokenKind::Literal;
        }
        self.advance_byte();
        if self.char_at(0).is_some_and(is_ident_start_char) {
            self.consume_ident_tail();
            TokenKind::Lifetime
        } else {
            TokenKind::Punct
        }
    }

    fn consume_ident_tail(&mut self) {
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.advance_byte();
            } else if !b.is_ascii()
                && self.src[self.pos..]
                    .chars()
                    .next()
                    .is_some_and(char::is_alphanumeric)
            {
                self.advance_char();
            } else {
                break;
            }
        }
    }

    fn scan_number(&mut self) {
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_alphanumeric()
                || b == b'_'
                || (b == b'.' && self.peek(1).is_some_and(|n| n.is_ascii_digit()))
            {
                self.advance_byte();
            } else {
                break;
            }
        }
    }

    fn scan_punct(&mut self) {
        let rest = &self.src[self.pos..];
        for multi in [
            "<==>", "==>", "<==", "..=", "::", "->", "=>", "<=", ">=", "==", "!=", "&&", "||",
            "..", "+=", "-=", "*=", "/=", "%=", "<<", ">>",
        ] {
            if rest.starts_with(multi) {
                for _ in 0..multi.len() {
                    self.advance_byte();
                }
                return;
            }
        }
        self.advance_char();
    }
}

fn is_ident_start_char(ch: char) -> bool {
    ch == '_' || ch.is_alphabetic()
}

fn build_token_trees(tokens: Vec<Token>) -> Vec<TokenTree> {
    let mut root: Vec<TokenTree> = Vec::new();
    let mut stack: Vec<(Delim, usize, usize, Vec<TokenTree>)> = Vec::new();

    for tok in tokens {
        if tok.kind == TokenKind::Punct {
            let open = match tok.text.as_str() {
                "(" => Some(Delim::Paren),
                "[" => Some(Delim::Bracket),
                "{" => Some(Delim::Brace),
                _ => None,
            };
            if let Some(delim) = open {
                if stack.len() < MAX_TREE_DEPTH {
                    stack.push((delim, tok.line, tok.col, Vec::new()));
                    continue;
                }
            }
            let close = match tok.text.as_str() {
                ")" => Some(Delim::Paren),
                "]" => Some(Delim::Bracket),
                "}" => Some(Delim::Brace),
                _ => None,
            };
            if let Some(delim) = close {
                if let Some(pos) = stack.iter().rposition(|(d, _, _, _)| *d == delim) {
                    close_groups_to(&mut stack, &mut root, pos);
                    continue;
                }
            }
        }
        let leaf = TokenTree::Leaf(tok);
        if let Some((_, _, _, parent)) = stack.last_mut() {
            parent.push(leaf);
        } else {
            root.push(leaf);
        }
    }
    close_groups_to(&mut stack, &mut root, 0);
    root
}

fn close_groups_to(
    stack: &mut Vec<(Delim, usize, usize, Vec<TokenTree>)>,
    root: &mut Vec<TokenTree>,
    target_len: usize,
) {
    while stack.len() > target_len {
        let (delim, line, col, children) = stack.pop().unwrap();
        let group = TokenTree::Group {
            delim,
            tokens: children,
            line,
            col,
        };
        if let Some((_, _, _, parent)) = stack.last_mut() {
            parent.push(group);
        } else {
            root.push(group);
        }
    }
}

fn needs_space(prev: &str, next: &str) -> bool {
    !(matches!(prev, "(" | "[" | "::" | "." | "#" | "&" | "!")
        || matches!(next, ")" | "]" | "," | ";" | "::" | "." | "(" | "["))
}
