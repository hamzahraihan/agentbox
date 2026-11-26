//! Render-only terminal escape stripping. Core text stays byte-exact.

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod tests {
    use super::strip_escapes;

    #[test]
    fn strips_csi_and_osc_and_keeps_plain_text() {
        assert_eq!(strip_escapes("\u{1b}[31mred\u{1b}[0m"), "red");
        assert_eq!(strip_escapes("\u{1b}]0;title\u{7}hello"), "hello");
        assert_eq!(strip_escapes("plain\n"), "plain\n");
    }

    #[test]
    fn strips_a_lone_escape_sequence() {
        assert_eq!(strip_escapes("a\u{1b}7b"), "ab");
    }
}

/// Remove CSI, OSC and single-character escape sequences from *text*.
#[allow(dead_code, clippy::while_let_on_iterator)]
pub fn strip_escapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\u{1b}' {
            out.push(ch);
            continue;
        }
        match chars.peek().copied() {
            Some('[') => {
                chars.next();
                while let Some(next) = chars.next() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            Some(']') => {
                chars.next();
                while let Some(next) = chars.next() {
                    if next == '\u{7}' {
                        break;
                    }
                    if next == '\u{1b}' && chars.peek() == Some(&'\\') {
                        chars.next();
                        break;
                    }
                }
            }
            Some(_) => {
                chars.next();
            }
            None => {}
        }
    }
    out
}
