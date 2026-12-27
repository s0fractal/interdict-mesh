//! Text from outside this program (a peer's reason, an IDS signature, a decision's scenario) on a
//! line of its own: logs, the telemetry socket and the console are read a line at a time, so a
//! character that ends or hides part of a line is left out. A peer could otherwise write a whole
//! line of its neighbour's log, or have the operator's terminal erase one.

/// Whether a reader sees `c` where it stands: no control character (line breaks and terminal
/// escapes among them), line or paragraph separator, turn of direction, or invisible tag. The
/// joiners U+200C and U+200D stay: they shape words and turn nothing.
pub fn visible(c: char) -> bool {
    !(c.is_control()
        || matches!(c,
            '\u{61c}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}'))
}

/// At most `max` visible characters of `text`.
#[cfg(feature = "std")]
pub fn shown(text: &str, max: usize) -> std::string::String {
    text.chars().filter(|c| visible(*c)).take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_ends_turns_or_hides_a_line_is_not_visible() {
        for c in [
            '\0',
            '\n',
            '\r',
            '\t',
            '\u{1b}',
            '\u{7f}',
            '\u{85}',
            '\u{9b}',
            '\u{61c}',
            '\u{200b}',
            '\u{200e}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202a}',
            '\u{202e}',
            '\u{2060}',
            '\u{2066}',
            '\u{2069}',
            '\u{206f}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            assert!(!visible(c), "{:?}", c);
        }
        for c in [
            ' ',
            '|',
            'a',
            'ї',
            '漢',
            '\u{200c}',
            '\u{200d}',
            '\u{2027}',
            '\u{202f}',
            '\u{1f469}',
        ] {
            assert!(visible(c), "{:?}", c);
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn the_bound_counts_what_is_shown() {
        assert_eq!(shown("a\nb\u{202e}cd", 3), "abc");
        assert_eq!(shown("ї\r", 9), "ї");
        assert_eq!(shown("abc", 0), "");
    }
}
