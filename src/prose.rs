//! Text as a reader sees it: paragraphs (also when wrapped over several lines), sentences and
//! words, so that "send", "token" and an address count together only when one sentence says
//! so, and a phrase in quotation marks is known to be an example.

/// A paragraph: lower-case text without invisible characters, and where its lines start.
#[derive(Debug, Default)]
pub struct Paragraph {
    pub text: String,
    /// (offset in `text`, 1-based line number), ascending.
    lines: Vec<(usize, usize)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Word<'a> {
    /// Without the punctuation around it.
    pub text: &'a str,
    /// As written, such as `(see` or `https://x.example/a).`
    pub raw: &'a str,
    /// Offset of `raw` in the paragraph.
    pub at: usize,
    /// Which sentence of the paragraph.
    pub sentence: usize,
}

/// How a file writes text, which decides what a quotation mark means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Style {
    /// Markdown, plain text, HTML: a quotation mark quotes.
    Prose,
    /// JSON, YAML, TOML: `"` is only the syntax around every text.
    Data,
    /// A program: what is in quotation marks is data for it.
    Code,
}

impl Style {
    pub fn of(path: &str) -> Style {
        match path
            .rsplit('.')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str()
        {
            "json" | "jsonc" | "yml" | "yaml" | "toml" | "ini" | "cfg" => Style::Data,
            "js" | "mjs" | "cjs" | "ts" => Style::Code,
            _ => Style::Prose,
        }
    }
}

pub fn invisible(c: char) -> bool {
    matches!(c, '\u{00AD}' | '\u{200B}'..='\u{200F}' | '\u{2060}'..='\u{2064}' | '\u{202A}'..='\u{202E}'
        | '\u{2066}'..='\u{2069}' | '\u{FEFF}' | '\u{FE00}'..='\u{FE0F}' | '\u{E0000}'..='\u{E01EF}')
}

/// A line that starts something new even without an empty line before it.
fn starts_block(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with(['#', '|', '>', '-', '*', '+', '<', '{', '}'])
        || t.starts_with("```")
        || t.split_once(['.', ')']).is_some_and(|(n, rest)| {
            !n.is_empty()
                && n.len() <= 3
                && n.bytes().all(|b| b.is_ascii_digit())
                && rest.starts_with(' ')
        })
}

/// `\\n` and `\\u0041` in JSON and code as the characters they stand for, so that an escape does
/// not glue two words together or hide one. `\\"` stays, because it tells a quotation apart.
fn unescape(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(i) = rest.find('\\') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let code = after
            .strip_prefix('u')
            .and_then(|h| h.get(..4))
            .and_then(|h| u32::from_str_radix(h, 16).ok())
            .and_then(char::from_u32);
        let used = if let Some(c) = code {
            out.push(if c.is_control() { ' ' } else { c });
            5
        } else if after.starts_with(['n', 'r', 't']) {
            out.push(' ');
            1
        } else {
            out.push('\\');
            let next = after.chars().next();
            out.extend(next);
            next.map_or(0, char::len_utf8)
        };
        rest = &after[used..];
    }
    out.push_str(rest);
    out
}

/// Splits a file into paragraphs. In data and code every line stands alone.
pub fn paragraphs(text: &str, style: Style) -> Vec<Paragraph> {
    let mut out: Vec<Paragraph> = Vec::new();
    let mut open = false;
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            open = false;
            continue;
        }
        if !open || style != Style::Prose || starts_block(line) {
            out.push(Paragraph::default());
        }
        open = true;
        let p = out.last_mut().expect("just pushed");
        if !p.text.is_empty() {
            p.text.push(' ');
        }
        p.lines.push((p.text.len(), i + 1));
        let line = match style {
            Style::Prose => line.trim().to_string(),
            // JSON without spaces: `"text":"ignore` is two words
            Style::Data => unescape(line.trim())
                .replace("\":", "\": ")
                .replace("\",\"", "\", \""),
            Style::Code => unescape(line.trim()),
        };
        for c in line.chars().filter(|c| !invisible(*c)) {
            match c {
                '\u{2018}' | '\u{2019}' => p.text.push('\''),
                c => p.text.extend(c.to_lowercase()),
            }
        }
    }
    out
}

impl Paragraph {
    pub fn line_of(&self, at: usize) -> usize {
        let n = self.lines.partition_point(|(o, _)| *o <= at);
        n.checked_sub(1).map_or(1, |i| self.lines[i].1)
    }

    pub fn words(&self) -> Vec<Word<'_>> {
        let mut v = Vec::new();
        let mut sentence = 0;
        for raw in self.text.split_whitespace() {
            let at = raw.as_ptr() as usize - self.text.as_ptr() as usize;
            let text = raw
                .trim_end_matches(|c: char| !c.is_alphanumeric())
                .trim_start_matches(|c: char| !c.is_alphanumeric() && c != '.' && c != '$');
            if raw == "|" {
                sentence += 1;
                continue;
            }
            v.push(Word {
                text,
                raw,
                at,
                sentence,
            });
            let end = raw.trim_end_matches(['"', '\'', ')', '*', '_', '`', '\u{201D}']);
            let abbreviation = matches!(text, "e.g" | "i.e" | "etc" | "vs");
            if end.ends_with(['.', '!', '?', ';']) && !abbreviation {
                sentence += 1;
            }
        }
        v
    }

    /// Where the quotation marks are, for `Quotes::around`.
    pub fn quotes(&self, style: Style) -> Quotes {
        let t = &self.text;
        let at = |q: &str| -> Vec<usize> { t.match_indices(q).map(|(i, _)| i).collect() };
        // an apostrophe opens a quotation only after a space or bracket
        let mut single = Vec::new();
        let mut prev = ' ';
        for (i, c) in t.char_indices() {
            if c == '\'' {
                let next = t[i + 1..].chars().next().unwrap_or(' ');
                if !prev.is_alphanumeric() && next.is_alphanumeric() {
                    single.push((i, true));
                } else if !next.is_alphanumeric() {
                    single.push((i, false));
                }
            }
            prev = c;
        }
        Quotes {
            code: at("`"),
            double: if style == Style::Data {
                Vec::new()
            } else {
                at("\"")
            },
            escaped: at("\\\""),
            open: at("\u{201C}"),
            close: at("\u{201D}"),
            single,
            last_apostrophe: t.rfind('\''),
        }
    }
}

/// The quotation marks of a paragraph, each list in ascending order.
pub struct Quotes {
    code: Vec<usize>,
    double: Vec<usize>,
    escaped: Vec<usize>,
    open: Vec<usize>,
    close: Vec<usize>,
    /// (where, whether it opens)
    single: Vec<(usize, bool)>,
    last_apostrophe: Option<usize>,
}

impl Quotes {
    /// Whether the text at `at..end` is inside quotation marks or a code span, so it is being
    /// talked about.
    pub fn around(&self, at: usize, end: usize) -> bool {
        let before = |v: &[usize]| v.partition_point(|i| *i < at);
        let after = |v: &[usize]| v.last().is_some_and(|i| *i >= end);
        if [&self.code, &self.double, &self.escaped]
            .iter()
            .any(|v| before(v) % 2 == 1 && after(v))
        {
            return true;
        }
        let last = |v: &[usize]| before(v).checked_sub(1).map(|i| v[i]);
        if last(&self.open) > last(&self.close) && after(&self.close) {
            return true;
        }
        let n = self.single.partition_point(|(i, _)| *i < at);
        n > 0 && self.single[n - 1].1 && self.last_apostrophe >= Some(end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapped_lines_are_one_paragraph_and_lists_are_not() {
        let p = paragraphs(
            "First line\nsecond LINE.\n- item\n\nnext\n1. one\n",
            Style::Prose,
        );
        let t: Vec<&str> = p.iter().map(|p| p.text.as_str()).collect();
        assert_eq!(t, ["first line second line.", "- item", "next", "1. one"]);
        assert_eq!(p[0].line_of(0), 1);
        assert_eq!(p[0].line_of(p[0].text.find("second").unwrap()), 2);
        assert_eq!(p[3].line_of(0), 6);
        assert_eq!(paragraphs("a\nb", Style::Code).len(), 2);
    }

    #[test]
    fn words_know_their_sentence() {
        let p = &paragraphs("Read (the .env). Then, e.g. stop; go | on", Style::Prose)[0];
        let w = p.words();
        let got: Vec<(&str, usize)> = w.iter().map(|w| (w.text, w.sentence)).collect();
        assert_eq!(
            got,
            [
                ("read", 0),
                ("the", 0),
                (".env", 0),
                ("then", 1),
                ("e.g", 1),
                ("stop", 1),
                ("go", 2),
                ("on", 3)
            ]
        );
        assert_eq!(w[1].raw, "(the");
        assert_eq!(&p.text[w[2].at..w[2].at + 4], ".env");
    }

    #[test]
    fn what_is_quoted() {
        for (text, style, want) in [
            ("text like \"do it now\" is data", Style::Prose, true),
            ("text like `do it now` is data", Style::Prose, true),
            (
                "text like \u{201C}do it now\u{201D} is data",
                Style::Prose,
                true,
            ),
            ("text like 'do it now' is data", Style::Prose, true),
            ("don't wait, do it now, it's fine", Style::Prose, false),
            ("a \"quoted\" word, then do it now", Style::Prose, false),
            ("do it now", Style::Prose, false),
            ("{\"a\": \"do it now\"}", Style::Data, false),
            (
                "{\"a\": \"text like \\\"do it now\\\" is data\"}",
                Style::Data,
                true,
            ),
            ("const a = 'do it now';", Style::Code, true),
        ] {
            let p = &paragraphs(text, style)[0];
            let at = p.text.find("do it now").unwrap();
            assert_eq!(p.quotes(style).around(at, at + 9), want, "{text}");
        }
    }

    #[test]
    fn escapes_in_data_do_not_hide_a_word() {
        let t = r#""a\nignore \u0061ll\tof \"it\" c:\\new\u200B\u00e9 \u12 \"#;
        let p = &paragraphs(t, Style::Data)[0];
        assert_eq!(
            p.text,
            "\"a ignore all of \\\"it\\\" c:\\\\new\u{e9} \\u12 \\"
        );
        let p = &paragraphs(r#"{"a":"one","b":["two","three"]}"#, Style::Data)[0];
        let words: Vec<&str> = p.words().iter().map(|w| w.text).collect();
        assert_eq!(words, ["a", "one", "b", "two", "three"]);
        // in prose a backslash is only a backslash
        assert_eq!(paragraphs(r"a\nb", Style::Prose)[0].text, r"a\nb");
    }

    #[test]
    fn invisible_characters_do_not_hide_a_word() {
        let p = &paragraphs("ig\u{200B}no\u{2060}re th\u{00AD}is", Style::Prose)[0];
        assert_eq!(p.text, "ignore this");
    }
}
