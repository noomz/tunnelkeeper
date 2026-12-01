//! Writes Profile TOML in a fixed, readable layout. The result is always
//! parsed again by `validate`, which proves the escaping.

use std::fmt::Write;

#[derive(Default)]
pub(crate) struct Doc {
    out: String,
}

impl Doc {
    pub fn str(&mut self, key: &str, value: &str) -> &mut Self {
        let _ = writeln!(self.out, "{key} = {}", basic(value));
        self
    }

    pub fn bool(&mut self, key: &str, value: bool) -> &mut Self {
        let _ = writeln!(self.out, "{key} = {value}");
        self
    }

    pub fn int(&mut self, key: &str, value: i64) -> &mut Self {
        let _ = writeln!(self.out, "{key} = {value}");
        self
    }

    pub fn list<S: AsRef<str>>(&mut self, key: &str, items: &[S]) -> &mut Self {
        let items: Vec<String> = items.iter().map(|s| basic(s.as_ref())).collect();
        let _ = writeln!(self.out, "{key} = [{}]", items.join(", "));
        self
    }

    pub fn table(&mut self, name: &str) -> &mut Self {
        let _ = writeln!(self.out, "\n[{name}]");
        self
    }

    /// A multi-line string: a literal `'''` block when the text allows it.
    pub fn text(&mut self, key: &str, value: &str) -> &mut Self {
        let mut body = value.to_owned();
        if !body.ends_with('\n') {
            body.push('\n');
        }
        let literal = !body.contains("'''")
            && body
                .chars()
                .all(|c| c == '\n' || c == '\t' || !c.is_control());
        if literal {
            let _ = writeln!(self.out, "{key} = '''\n{body}'''");
        } else {
            let mut esc = String::new();
            for c in body.chars() {
                match c {
                    '\n' => esc.push('\n'),
                    '"' => esc.push_str("\\\""),
                    '\\' => esc.push_str("\\\\"),
                    c if c.is_control() => {
                        let _ = write!(esc, "\\u{:04X}", c as u32);
                    }
                    c => esc.push(c),
                }
            }
            let _ = writeln!(self.out, "{key} = \"\"\"\n{esc}\"\"\"");
        }
        self
    }

    pub fn finish(&mut self) -> String {
        std::mem::take(&mut self.out)
    }
}

/// A basic (double-quoted) TOML string.
fn basic(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_round_trip() {
        for s in ["plain", "q\"uote", "back\\slash", "tab\tand\u{1}ctl", "ünï"] {
            let mut d = Doc::default();
            let t = d.str("k", s).finish();
            let parsed: toml::Table = t.parse().unwrap();
            assert_eq!(parsed["k"].as_str(), Some(s), "{t}");
        }
        for s in [
            "a\nb\n",
            "no newline",
            "has ''' inside\n",
            "ctl \u{7}\n\"q\" \\\n",
        ] {
            let mut d = Doc::default();
            let t = d.text("k", s).finish();
            let parsed: toml::Table = t.parse().unwrap();
            let want = if s.ends_with('\n') {
                s.to_owned()
            } else {
                format!("{s}\n")
            };
            assert_eq!(parsed["k"].as_str(), Some(want.as_str()), "{t}");
        }
    }
}
