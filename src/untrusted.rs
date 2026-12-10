//! Text that came from the network: device names, banners, descriptions,
//! Wi-Fi names. Anything nearby can send these, so before they're kept or
//! shown they lose characters that could rewrite a terminal (escape codes),
//! disguise text (direction overrides, invisible characters) or bloat the
//! saved inventory (no length limit).

/// Longest name, model or similar short field kept.
pub const NAME: usize = 128;
/// Longest banner or description kept.
pub const TEXT: usize = 200;

/// `s` without control, direction-override or invisible characters, with
/// runs of whitespace collapsed, and at most `max` characters long.
pub fn clean(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max * 4));
    let mut count = 0;
    let mut space = false;
    for c in s.chars() {
        let c = if c.is_whitespace() { ' ' } else { c };
        if c == ' ' {
            space = !out.is_empty();
            continue;
        }
        if c.is_control() || hidden(c) {
            continue;
        }
        if space {
            if count + 1 >= max {
                break;
            }
            out.push(' ');
            count += 1;
            space = false;
        }
        if count >= max {
            break;
        }
        out.push(c);
        count += 1;
    }
    out
}

/// Characters that change how text around them looks without showing up
/// themselves.
fn hidden(c: char) -> bool {
    matches!(c,
        '\u{200B}'..='\u{200F}' // zero-width space/joiners, LTR/RTL marks
        | '\u{202A}'..='\u{202E}' // direction embeddings and overrides
        | '\u{2060}'..='\u{2064}' // word joiner, invisible operators
        | '\u{2066}'..='\u{2069}' // direction isolates
        | '\u{FEFF}' // byte-order mark
        | '\u{FFF9}'..='\u{FFFB}' // interlinear annotations
    )
}

pub fn clean_opt(s: &mut Option<String>, max: usize) {
    if let Some(v) = s {
        *v = clean(v, max);
        if v.is_empty() {
            *s = None;
        }
    }
}

pub fn clean_in_place(s: &mut String, max: usize) {
    *s = clean(s, max);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removes_escape_codes_and_disguises() {
        assert_eq!(clean("a\x1b[2Jb\u{202e}c", 64), "a[2Jbc");
        assert_eq!(clean("\x1b]0;pwned\x07Kim's\u{200b} phone", 64), "]0;pwnedKim's phone");
        assert_eq!(clean("  two \t\n words  ", 64), "two words");
        assert_eq!(clean("caf\u{e9} \u{7535}\u{8111}", 64), "caf\u{e9} \u{7535}\u{8111}", "ordinary text is kept");
    }

    #[test]
    fn caps_length() {
        assert_eq!(clean(&"x".repeat(60_000), NAME).chars().count(), NAME);
        assert_eq!(clean("abc def", 5), "abc d");
        assert_eq!(clean("abcd efgh", 5), "abcd", "no trailing space at the cut");
        let mut o = Some("\u{1b}".to_string());
        clean_opt(&mut o, 10);
        assert_eq!(o, None, "nothing left means nothing");
    }
}
