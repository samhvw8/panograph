//! Small, allocation-light token scanner shared by the source-level fact collectors.
//!
//! `pano-extract` owns the AST walk. The facts collected here (struct field types, listener
//! registrations, composite-literal assignments, template arguments, ...) only need tokens with
//! balanced brackets, so a scan avoids a second tree-sitter parse of every file.

/// Lexical family of a source language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dialect {
    JsTs,
    Python,
    Ruby,
    Go,
    Rust,
    Cpp,
    Java,
    Swift,
    ObjC,
}

impl Dialect {
    pub(crate) fn from_language(language: &str) -> Option<Self> {
        Some(match language {
            "typescript" | "tsx" | "javascript" | "jsx" | "svelte" | "vue" | "astro" => Self::JsTs,
            "python" => Self::Python,
            "ruby" => Self::Ruby,
            "go" => Self::Go,
            "rust" => Self::Rust,
            "cpp" | "cuda" => Self::Cpp,
            "java" | "csharp" => Self::Java,
            "swift" => Self::Swift,
            "objc" | "objcpp" => Self::ObjC,
            _ => return None,
        })
    }

    const fn hash_comments(self) -> bool {
        matches!(self, Self::Python | Self::Ruby)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokKind {
    Ident,
    /// String literal; `text` is the content without quotes or prefix.
    Str,
    Num,
    Punct,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Tok<'a> {
    pub(crate) kind: TokKind,
    pub(crate) text: &'a str,
    /// 1-based line.
    pub(crate) line: u32,
    /// 0-based byte column.
    pub(crate) col: u16,
    /// `true` when at least one line break separates this token from the previous one.
    pub(crate) nl_before: bool,
}

/// Token stream plus the bracket structure of `(`, `[` and `{`.
pub(crate) struct Tokens<'a> {
    pub(crate) toks: Vec<Tok<'a>>,
    close: Vec<u32>,
    /// Innermost opener around each token; for a closer, its own opener.
    parent: Vec<u32>,
}

const NO_CLOSE: u32 = u32::MAX;

const PAIRS: &[&str] = &["::", "->", "=>", "?.", ":=", "==", "!=", "&&", "||", "<-"];

impl<'a> Tokens<'a> {
    pub(crate) fn lex(src: &'a str, dialect: Dialect) -> Self {
        let toks = Lexer { src, bytes: src.as_bytes(), dialect }.run();
        let mut close = vec![NO_CLOSE; toks.len()];
        let mut parent = vec![NO_CLOSE; toks.len()];
        let mut stack: Vec<(usize, &str)> = Vec::new();
        for (i, t) in toks.iter().enumerate() {
            parent[i] = stack
                .last()
                .map_or(NO_CLOSE, |&(p, _)| u32::try_from(p).unwrap_or(NO_CLOSE));
            if t.kind != TokKind::Punct {
                continue;
            }
            match t.text {
                "(" | "[" | "{" => stack.push((i, t.text)),
                ")" | "]" | "}" => {
                    let open = match t.text {
                        ")" => "(",
                        "]" => "[",
                        _ => "{",
                    };
                    // Drop unbalanced inner openers instead of mis-pairing the rest of the file.
                    if let Some(pos) = stack.iter().rposition(|(_, o)| *o == open) {
                        close[stack[pos].0] = u32::try_from(i).unwrap_or(NO_CLOSE);
                        parent[i] = u32::try_from(stack[pos].0).unwrap_or(NO_CLOSE);
                        stack.truncate(pos);
                    }
                }
                _ => {}
            }
        }
        Self { toks, close, parent }
    }

    pub(crate) fn len(&self) -> usize {
        self.toks.len()
    }

    pub(crate) fn get(&self, i: usize) -> Option<&Tok<'a>> {
        self.toks.get(i)
    }

    /// Text of token `i` when it is not a string literal, else `""`.
    pub(crate) fn text(&self, i: usize) -> &'a str {
        match self.toks.get(i) {
            Some(t) if t.kind != TokKind::Str => t.text,
            _ => "",
        }
    }

    pub(crate) fn is(&self, i: usize, punct: &str) -> bool {
        self.toks
            .get(i)
            .is_some_and(|t| t.kind == TokKind::Punct && t.text == punct)
    }

    pub(crate) fn ident(&self, i: usize) -> Option<&'a str> {
        self.toks
            .get(i)
            .filter(|t| t.kind == TokKind::Ident)
            .map(|t| t.text)
    }

    pub(crate) fn string(&self, i: usize) -> Option<&'a str> {
        self.toks
            .get(i)
            .filter(|t| t.kind == TokKind::Str)
            .map(|t| t.text)
    }

    /// Index of the bracket that closes the opener at `i`.
    pub(crate) fn close_of(&self, i: usize) -> Option<usize> {
        self.close
            .get(i)
            .copied()
            .filter(|&c| c != NO_CLOSE)
            .map(|c| c as usize)
    }

    /// Index of the innermost bracket around token `i`; for a closer, its opener.
    pub(crate) fn open_of(&self, i: usize) -> Option<usize> {
        self.parent
            .get(i)
            .copied()
            .filter(|&p| p != NO_CLOSE)
            .map(|p| p as usize)
    }

    /// Token range of the innermost `{` block around token `i`, or the whole file.
    pub(crate) fn block_around(&self, i: usize) -> (usize, usize) {
        let mut at = i;
        while let Some(open) = self.open_of(at) {
            if self.is(open, "{")
                && let Some(close) = self.close_of(open)
            {
                return (open + 1, close);
            }
            at = open;
        }
        (0, self.len())
    }

    /// Token ranges of the comma-separated items strictly inside the bracket opened at `open`.
    pub(crate) fn items(&self, open: usize) -> Vec<(usize, usize)> {
        let Some(end) = self.close_of(open) else {
            return Vec::new();
        };
        self.split_commas(open + 1, end)
    }

    pub(crate) fn split_commas(&self, start: usize, end: usize) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut item_start = start;
        let mut i = start;
        while i < end {
            if let Some(c) = self.close_of(i)
                && c < end
            {
                i = c + 1;
                continue;
            }
            if self.is(i, ",") {
                if i > item_start {
                    out.push((item_start, i));
                }
                item_start = i + 1;
            }
            i += 1;
        }
        if end > item_start {
            out.push((item_start, end));
        }
        out
    }

    /// Index just past the `>` that closes the `<` at `i`, for type-argument lists only.
    pub(crate) fn angle_end(&self, i: usize) -> Option<usize> {
        if !self.is(i, "<") {
            return None;
        }
        let mut depth = 0usize;
        let mut j = i;
        while j < self.len() && j < i + 96 {
            match self.text(j) {
                "<" => depth += 1,
                ">" => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(j + 1);
                    }
                }
                ";" | "{" | "}" | "&&" | "||" => return None,
                "(" | "[" => j = self.close_of(j)?,
                _ => {}
            }
            j += 1;
        }
        None
    }
}

struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    dialect: Dialect,
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$' || b >= 0x80
}

const fn is_ident_byte(b: u8) -> bool {
    is_ident_start(b) || b.is_ascii_digit()
}

impl<'a> Lexer<'a> {
    fn at(&self, i: usize) -> u8 {
        self.bytes.get(i).copied().unwrap_or(0)
    }

    fn run(&self) -> Vec<Tok<'a>> {
        let mut out: Vec<Tok<'a>> = Vec::with_capacity(self.bytes.len() / 5);
        let mut i = 0usize;
        let mut line = 1u32;
        let mut line_start = 0usize;
        let mut nl = true;
        while i < self.bytes.len() {
            let b = self.bytes[i];
            if b == b'\n' {
                line += 1;
                i += 1;
                line_start = i;
                nl = true;
                continue;
            }
            if b.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            let start = i;
            let (kind, text_range, end) = if let Some(end) = self.skip_comment(i, nl) {
                self.count_lines(start, end, &mut line, &mut line_start, &mut nl);
                i = end;
                continue;
            } else if let Some((s, e, end)) = self.string_at(i, &out) {
                (TokKind::Str, (s, e), end)
            } else if is_ident_start(b) {
                let mut e = i + 1;
                while is_ident_byte(self.at(e)) {
                    e += 1;
                }
                // Ruby predicate and bang methods (`valid?`, `save!`).
                if self.dialect == Dialect::Ruby
                    && matches!(self.at(e), b'?' | b'!')
                    && self.at(e + 1) != b'='
                {
                    e += 1;
                }
                (TokKind::Ident, (i, e), e)
            } else if b.is_ascii_digit() {
                let mut e = i + 1;
                while is_ident_byte(self.at(e))
                    || (self.at(e) == b'.' && self.at(e + 1).is_ascii_digit())
                {
                    e += 1;
                }
                (TokKind::Num, (i, e), e)
            } else {
                let two = self.src.get(i..i + 2).unwrap_or("");
                let e = if PAIRS.contains(&two) { i + 2 } else { i + 1 };
                (TokKind::Punct, (i, e), e)
            };
            let text = self.src.get(text_range.0..text_range.1).unwrap_or("");
            out.push(Tok {
                kind,
                text,
                line,
                col: u16::try_from(start - line_start).unwrap_or(u16::MAX),
                nl_before: nl,
            });
            nl = false;
            let mut crossed = false;
            self.count_lines(start, end, &mut line, &mut line_start, &mut crossed);
            i = end;
        }
        out
    }

    fn count_lines(
        &self,
        start: usize,
        end: usize,
        line: &mut u32,
        line_start: &mut usize,
        nl: &mut bool,
    ) {
        for (off, &b) in self.bytes[start..end.min(self.bytes.len())].iter().enumerate() {
            if b == b'\n' {
                *line += 1;
                *line_start = start + off + 1;
                *nl = true;
            }
        }
    }

    fn line_end(&self, i: usize) -> usize {
        self.bytes[i..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(self.bytes.len(), |p| i + p)
    }

    fn skip_comment(&self, i: usize, at_line_start: bool) -> Option<usize> {
        let b = self.at(i);
        if self.dialect.hash_comments() {
            return (b == b'#').then(|| self.line_end(i));
        }
        if b == b'/' && self.at(i + 1) == b'/' {
            return Some(self.line_end(i));
        }
        if b == b'/' && self.at(i + 1) == b'*' {
            let end = self.src.get(i + 2..).and_then(|s| s.find("*/"));
            return Some(end.map_or(self.bytes.len(), |p| i + 2 + p + 2));
        }
        // Preprocessor directives never carry calls worth a fact.
        if b == b'#' && at_line_start && matches!(self.dialect, Dialect::Cpp | Dialect::ObjC) {
            let mut end = self.line_end(i);
            while end > i && self.bytes[end - 1] == b'\\' && end < self.bytes.len() {
                end = self.line_end(end + 1);
            }
            return Some(end);
        }
        None
    }

    /// `(content start, content end, token end)` for a string literal that starts at `i`.
    fn string_at(&self, i: usize, prev: &[Tok<'a>]) -> Option<(usize, usize, usize)> {
        let b = self.at(i);
        match b {
            b'"' | b'\'' => {
                if b == b'\'' && self.dialect == Dialect::Rust {
                    return self.rust_char(i);
                }
                if self.at(i + 1) == b && self.at(i + 2) == b {
                    let quote = self.src.get(i..i + 3)?;
                    let body = i + 3;
                    let close = self.src.get(body..).and_then(|s| s.find(quote));
                    let e = close.map_or(self.bytes.len(), |p| body + p);
                    return Some((body, e, (e + 3).min(self.bytes.len())));
                }
                Some(self.quoted(i + 1, b, self.dialect == Dialect::Rust))
            }
            b'`' if matches!(self.dialect, Dialect::JsTs | Dialect::Go) => {
                Some(self.backtick(i + 1))
            }
            b'r' | b'b' if self.dialect == Dialect::Rust => self.rust_raw(i),
            b'@' if self.dialect == Dialect::ObjC && self.at(i + 1) == b'"' => {
                Some(self.quoted(i + 2, b'"', false))
            }
            b'/' if self.dialect == Dialect::JsTs && Self::regex_allowed(prev) => self.regex(i),
            _ => None,
        }
    }

    fn quoted(&self, body: usize, quote: u8, multiline: bool) -> (usize, usize, usize) {
        let mut e = body;
        while e < self.bytes.len() {
            match self.bytes[e] {
                b'\\' => e += 2,
                b'\n' if !multiline => return (body, e, e),
                c if c == quote => return (body, e, e + 1),
                _ => e += 1,
            }
        }
        let end = self.bytes.len();
        (body.min(end), end, end)
    }

    fn backtick(&self, body: usize) -> (usize, usize, usize) {
        let mut e = body;
        let mut depth = 0usize;
        while e < self.bytes.len() {
            match self.bytes[e] {
                b'\\' if self.dialect == Dialect::JsTs => e += 1,
                b'$' if self.dialect == Dialect::JsTs && self.at(e + 1) == b'{' => {
                    depth += 1;
                    e += 1;
                }
                b'{' if depth > 0 => depth += 1,
                b'}' if depth > 0 => depth -= 1,
                b'`' if depth == 0 => return (body, e, e + 1),
                _ => {}
            }
            e += 1;
        }
        let end = self.bytes.len();
        (body.min(end), end, end)
    }

    /// `'x'` and `'\\n'` are characters; `'a` is a lifetime, scanned as punctuation + identifier.
    fn rust_char(&self, i: usize) -> Option<(usize, usize, usize)> {
        if self.at(i + 1) == b'\\' {
            return Some(self.quoted(i + 1, b'\'', false));
        }
        let ch = self.src.get(i + 1..)?.chars().next()?;
        let e = i + 1 + ch.len_utf8();
        (self.at(e) == b'\'').then_some((i + 1, e, e + 1))
    }

    fn rust_raw(&self, i: usize) -> Option<(usize, usize, usize)> {
        let mut j = i;
        if self.at(j) == b'b' {
            j += 1;
            if self.at(j) == b'"' {
                return Some(self.quoted(j + 1, b'"', true));
            }
        }
        if self.at(j) != b'r' {
            return None;
        }
        j += 1;
        let hashes = self.bytes[j..].iter().take_while(|&&b| b == b'#').count();
        j += hashes;
        if self.at(j) != b'"' {
            return None;
        }
        let body = j + 1;
        let closer = format!("\"{}", "#".repeat(hashes));
        let close = self.src.get(body..).and_then(|s| s.find(&closer));
        let e = close.map_or(self.bytes.len(), |p| body + p);
        Some((body, e, (e + closer.len()).min(self.bytes.len())))
    }

    fn regex_allowed(prev: &[Tok<'a>]) -> bool {
        prev.last().is_none_or(|t| match t.kind {
            TokKind::Punct => !matches!(t.text, ")" | "]" | "}"),
            TokKind::Ident => matches!(t.text, "return" | "typeof" | "case" | "in" | "of"),
            TokKind::Str | TokKind::Num => false,
        })
    }

    fn regex(&self, i: usize) -> Option<(usize, usize, usize)> {
        let mut e = i + 1;
        let mut in_class = false;
        while e < self.bytes.len() {
            match self.bytes[e] {
                b'\\' => e += 1,
                b'\n' => return None,
                b'[' => in_class = true,
                b']' => in_class = false,
                b'/' if !in_class => return Some((i + 1, e, e + 1)),
                _ => {}
            }
            e += 1;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn texts(src: &str, d: Dialect) -> Vec<String> {
        Tokens::lex(src, d)
            .toks
            .iter()
            .map(|t| t.text.to_owned())
            .collect()
    }

    #[test]
    fn comments_strings_and_regexes_never_leak_tokens() {
        assert_eq!(
            texts("a(/* b( */ 'c)', /[/)]/g) // d", Dialect::JsTs),
            ["a", "(", "c)", ",", "[/)]", "g", ")"]
        );
        assert_eq!(texts("x # y\nz", Dialect::Python), ["x", "z"]);
        assert_eq!(
            texts("f::<'a>('x', r#\"q\"#)", Dialect::Rust),
            ["f", "::", "<", "'", "a", ">", "(", "x", ",", "q", ")"]
        );
        assert_eq!(texts("#include <v>\nT::f();", Dialect::Cpp), ["T", "::", "f", "(", ")", ";"]);
    }

    #[test]
    fn items_split_only_on_top_level_commas() {
        let t = Tokens::lex("f(a, g(b, c), [d, e])", Dialect::JsTs);
        assert_eq!(t.items(1).len(), 3);
    }

    #[test]
    fn lines_and_columns_survive_multiline_literals() {
        let t = Tokens::lex("a = `x\ny`\n  b", Dialect::JsTs);
        let b = t.toks.last().expect("token");
        assert_eq!((b.text, b.line, b.col), ("b", 3, 2));
    }

    proptest! {
        /// No input makes the scanner panic, loop, or report tokens out of order.
        #[test]
        fn any_text_lexes_to_ordered_tokens(src in "[\\x00-\\x7Fé漢]{0,200}") {
            for d in [
                Dialect::JsTs, Dialect::Python, Dialect::Ruby, Dialect::Go,
                Dialect::Rust, Dialect::Cpp, Dialect::Swift, Dialect::ObjC,
            ] {
                let t = Tokens::lex(&src, d);
                for pair in t.toks.windows(2) {
                    prop_assert!((pair[0].line, pair[0].col) < (pair[1].line, pair[1].col));
                }
            }
        }
    }
}
