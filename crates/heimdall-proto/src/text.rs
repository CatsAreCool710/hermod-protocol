//! Text from elsewhere, made safe to show, print and speak.
//!
//! What other people and other servers write reaches a terminal, a page
//! and a screen reader. A control character in it could move a
//! terminal's cursor or change its colors. A mark that changes the way
//! text reads could hide what it says, and a character that takes no
//! room could split a word that is looked for, or make two different
//! strings look the same. Unicode keeps all of these in two general
//! categories, Control and Format: the bidirectional marks and their
//! overrides and isolates (U+061C, U+200E, U+200F, U+202A to U+202E,
//! U+2066 to U+2069), the zero-width space, joiners and no-break space
//! (U+200B to U+200D, U+2060, U+FEFF), the soft hyphen and the tag
//! characters. Both categories are left out, by the tables of the
//! `unicode-properties` crate, so a character a later Unicode version
//! adds to them is left out too.
//!
//! Leaving out the zero-width joiner shows an emoji made of several as
//! those several, and the zero-width non-joiner changes how some words
//! in Persian and in Indic scripts are joined. The letters stay.

use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};

/// What becomes of the ends of lines.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lines {
    /// A line feed stays one. The Unicode line and paragraph separators,
    /// which some terminals and screen readers also break at, go.
    Kept,
    /// Each becomes a space: nothing starts a line of its own.
    Joined,
}

fn safe(text: &str, lines: Lines) -> String {
    text.chars()
        .filter_map(|c| match (c, c.general_category()) {
            ('\n', _) if lines == Lines::Kept => Some('\n'),
            ('\n' | '\t', _) => Some(' '),
            (_, GeneralCategory::LineSeparator | GeneralCategory::ParagraphSeparator) => {
                (lines == Lines::Joined).then_some(' ')
            }
            (_, GeneralCategory::Control | GeneralCategory::Format) => None,
            _ => Some(c),
        })
        .collect()
}

/// `text` without control and format characters, with its line feeds
/// kept and each tab made a space.
pub fn printable(text: &str) -> String {
    safe(text, Lines::Kept)
}

/// `text` without control and format characters, on one line: each
/// line break and tab is a space, so that nothing in it starts a line
/// that passes for one of the program's own.
pub fn plain(text: &str) -> String {
    safe(text, Lines::Joined)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_and_format_characters_are_left_out() {
        // Escape sequences, and the marks that reverse or hide text.
        assert_eq!(printable("a\u{1b}[31mb\u{7}c\r"), "a[31mbc");
        for mark in [
            '\u{61c}',
            '\u{200e}',
            '\u{200f}',
            '\u{202a}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{200b}',
            '\u{200c}',
            '\u{200d}',
            '\u{2060}',
            '\u{feff}',
            '\u{ad}',
            '\u{e0041}',
        ] {
            let text = format!("Re{mark}solved");
            assert_eq!(printable(&text), "Resolved", "{:x}", mark as u32);
            assert_eq!(plain(&text), "Resolved", "{:x}", mark as u32);
        }
        // Letters, marks that combine, emoji and spaces stay.
        let kept = "Zo\u{eb} na\u{308}\u{ef}ve \u{1f600} \u{3042}\u{a0}x";
        assert_eq!(printable(kept), kept);
        assert_eq!(plain(kept), kept);
    }

    #[test]
    fn line_breaks_are_kept_or_made_spaces() {
        let text = "one\ntwo\tthree\u{2028}four\u{2029}five\u{85}six";
        assert_eq!(printable(text), "one\ntwo threefourfivesix");
        assert_eq!(plain(text), "one two three four fivesix");
    }
}
