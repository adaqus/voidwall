//! Percent-encoding and HTML entities in a body, decoded for the guards
//! (`encoded-content-decoding`).
//!
//! One pass over the bytes looks for `%` and `&`:
//!
//! - A percent run is a maximal run of `%` and two hex digits, in either case.
//!   Its bytes replace it only when they are valid UTF-8; otherwise the run
//!   stays as it is, and the pass goes on. `+` is never decoded.
//! - A numeric entity is `&#` and decimal digits, or `&#x` or `&#X` and hex
//!   digits, and `;`. Any number of leading zeros is accepted. It decodes to
//!   its value when that is a Unicode scalar value; otherwise it stays as it
//!   is. 128 to 159 are not mapped to Windows-1252 characters.
//! - A named entity is `&`, a name of the WHATWG list with its case, and `;`.
//!   A name without its `;` stays as it is.
//! - Three entities keep the ASCII result that the regex detectors gave
//!   before, in place of the WHATWG one: `&nbsp;` and the number 160 decode
//!   to a space, and `&hyphen;` to `-`. The other names for U+00A0 and
//!   U+2010 keep it.
//!
//! Only one layer is decoded: the pass goes on after the bytes it decoded, so
//! `%2540` becomes `%40` and `&amp;#64;` becomes `&#64;`.
//!
//! Each decoded character is its own edit, so a span names exactly the raw
//! bytes of its characters. An entity that stands for two characters is one
//! edit.
//!
//! The view is never longer than its input: a percent triplet is 3 bytes for
//! one byte, a numeric entity is at least as long as the UTF-8 of its value,
//! and the table keeps only the first character of `&nGt;` and `&nLt;`, the
//! two names that would be longer. Bytes that are not valid UTF-8 are copied
//! unchanged. Text where nothing decodes is not copied.

mod entities;

use bytes::Bytes;

use crate::structured::{EditMap, OwnedContextFragment};

use super::unit::UnitContent;
use entities::{ENTITIES, LONGEST_NAME};

/// A text with its percent-encoding and HTML entities decoded. No `Debug`: it
/// holds scanned text.
pub(crate) struct WebDecoded {
    pub(crate) view: Vec<u8>,
    /// One edit per decoded character, or per entity.
    pub(crate) edits: EditMap,
}

/// `bytes` with each percent run of valid UTF-8 and each entity decoded, or
/// `None` when nothing decodes.
pub(crate) fn decode(bytes: &[u8]) -> Option<WebDecoded> {
    let mut out: Option<WebDecoded> = None;
    // The end of the input already in the view.
    let mut copied = 0;
    // The bytes of the current percent run.
    let mut run = Vec::new();
    let mut i = 0;
    while let Some(found) = memchr::memchr2(b'%', b'&', &bytes[i..]) {
        let at = i + found;
        if bytes[at] == b'%' {
            let end = percent_run(bytes, at, &mut run);
            if end == at {
                i = at + 1;
                continue;
            }
            // A run that is not UTF-8 stays as it is, and the pass goes on
            // after it.
            i = end;
            let Ok(text) = std::str::from_utf8(&run) else {
                continue;
            };
            let out = start(&mut out, bytes, copied, at);
            let (mut view, mut raw) = (out.view.len(), at);
            for c in text.chars() {
                let len = c.len_utf8();
                out.edits.push(view, raw, len, 3 * len);
                view += len;
                raw += 3 * len;
            }
            out.view.extend_from_slice(&run);
            copied = end;
        } else {
            let Some((end, decoded)) = entity(bytes, at) else {
                i = at + 1;
                continue;
            };
            let out = start(&mut out, bytes, copied, at);
            let mut buf = [0; 4];
            let text: &str = match decoded {
                Entity::Number(c) => c.encode_utf8(&mut buf),
                Entity::Name(text) => text,
            };
            out.edits.push(out.view.len(), at, text.len(), end - at);
            out.view.extend_from_slice(text.as_bytes());
            copied = end;
            i = end;
        }
    }
    let mut out = out?;
    out.view.extend_from_slice(&bytes[copied..]);
    Some(out)
}

/// [`decode`] for a string: its decoded text, or `None` when nothing
/// decodes. The view of valid UTF-8 is valid UTF-8.
pub(crate) fn decode_str(text: &str) -> Option<String> {
    match String::from_utf8(decode(text.as_bytes())?.view) {
        Ok(view) => Some(view),
        Err(_) => {
            debug_assert!(false, "the view of a string is a string");
            None
        }
    }
}

/// A body unit with its percent-encoding and entities decoded, or `None`
/// when nothing decodes. The map of a plain-text unit goes into its `edits`,
/// that of a fragment value into its `view`, so a span maps through it and
/// then through the escapes. A structured unit is decoded value by value,
/// after its escapes; its key paths are not decoded.
pub(super) fn decode_content(content: &UnitContent) -> Option<UnitContent> {
    match content {
        UnitContent::PlainText { bytes, edits } => {
            debug_assert!(edits.is_empty(), "the view is built from raw text");
            let decoded = decode(bytes)?;
            Some(UnitContent::PlainText {
                bytes: Bytes::from(decoded.view),
                edits: decoded.edits.shared(),
            })
        }
        UnitContent::Structured { fragments } => {
            let views: Vec<Option<WebDecoded>> = fragments
                .iter()
                .map(|f| {
                    debug_assert!(f.view.is_empty(), "the view is built from raw text");
                    decode(f.value.as_bytes())
                })
                .collect();
            if views.iter().all(Option::is_none) {
                return None;
            }
            let fragments = fragments
                .iter()
                .zip(views)
                .map(|(f, view)| {
                    match view.map(|d| (String::from_utf8(d.view), d.edits.shared())) {
                        Some((Ok(value), view)) => OwnedContextFragment {
                            context: f.context.clone(),
                            value,
                            offset: f.offset,
                            escapes: f.escapes.clone(),
                            view,
                        },
                        Some((Err(_), _)) => {
                            debug_assert!(false, "the view of a string is a string");
                            f.clone()
                        }
                        None => f.clone(),
                    }
                })
                .collect();
            Some(UnitContent::Structured { fragments })
        }
    }
}

/// The view, made on the first decoded character, with the bytes from
/// `copied` to `at` added.
fn start<'a>(
    out: &'a mut Option<WebDecoded>,
    bytes: &[u8],
    copied: usize,
    at: usize,
) -> &'a mut WebDecoded {
    let out = out.get_or_insert_with(|| WebDecoded {
        view: Vec::with_capacity(bytes.len()),
        edits: EditMap::default(),
    });
    out.view.extend_from_slice(&bytes[copied..at]);
    out
}

/// The value of a hex digit, or `None`.
fn hex_digit(b: u8) -> Option<u8> {
    char::from(b)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

/// The end of the percent run that starts at `at`, or `at` when no triplet
/// starts there. Its bytes go into `run`.
fn percent_run(bytes: &[u8], at: usize, run: &mut Vec<u8>) -> usize {
    run.clear();
    let mut i = at;
    while let [b'%', high, low, ..] = bytes[i..]
        && let (Some(high), Some(low)) = (hex_digit(high), hex_digit(low))
    {
        run.push((high << 4) | low);
        i += 3;
    }
    i
}

/// A decoded entity.
enum Entity {
    Number(char),
    Name(&'static str),
}

/// The entity that starts with the `&` at `at`: its end, after its `;`, and
/// what it decodes to. `None` when no entity that decodes starts there.
fn entity(bytes: &[u8], at: usize) -> Option<(usize, Entity)> {
    if bytes.get(at + 1) == Some(&b'#') {
        let (base, digits) = match bytes.get(at + 2) {
            Some(b'x' | b'X') => (16, at + 3),
            _ => (10, at + 2),
        };
        let mut value: u32 = 0;
        let mut end = digits;
        while let Some(d) = bytes.get(end).and_then(|&b| char::from(b).to_digit(base)) {
            // A value past U+10FFFF stays past it, so a long number never
            // wraps around to a character.
            value = (value * base + d).min(0x11_0000);
            end += 1;
        }
        if end == digits || bytes.get(end) != Some(&b';') {
            return None;
        }
        // 160 is a space, as `&nbsp;` is; see the module comment.
        let value = if value == 0xA0 { 0x20 } else { value };
        // `None` for a surrogate or a value past U+10FFFF.
        let c = char::from_u32(value)?;
        return Some((end + 1, Entity::Number(c)));
    }
    let name_start = at + 1;
    let len = bytes[name_start..]
        .iter()
        .take(LONGEST_NAME + 1)
        .take_while(|b| b.is_ascii_alphanumeric())
        .count();
    let name_end = name_start + len;
    if len == 0 || len > LONGEST_NAME || bytes.get(name_end) != Some(&b';') {
        return None;
    }
    let name = &bytes[name_start..name_end];
    let index = ENTITIES
        .binary_search_by(|(entry, _)| entry.as_bytes().cmp(name))
        .ok()?;
    Some((name_end + 1, Entity::Name(ENTITIES[index].1)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use test_case::test_case;

    /// The view of `text`, as a string; `text` itself when nothing decodes.
    fn decoded(text: &str) -> String {
        decode(text.as_bytes())
            .map_or_else(|| text.to_owned(), |d| String::from_utf8(d.view).unwrap())
    }

    fn map(edits: &[(usize, usize, usize, usize)]) -> EditMap {
        let mut map = EditMap::default();
        for &(view, raw, view_len, raw_len) in edits {
            map.push(view, raw, view_len, raw_len);
        }
        map
    }

    /// `text` with every byte written as a percent triplet.
    fn percent_all(text: &str) -> String {
        text.bytes().map(|b| format!("%{b:02X}")).collect()
    }

    const EMAIL: &str = "jane.doe@example.com";

    // --- 1.1 The table ---

    /// The names that end with `;` in WHATWG's entities.json (SHA-256
    /// d741d877ac77c4194c4ad526b5b4a19aef8dfe411ab840a466891cdbb9f362e6).
    const NAMES_WITH_SEMICOLON: usize = 2125;

    #[test]
    fn the_table_holds_every_name_with_a_semicolon() {
        assert_eq!(ENTITIES.len(), NAMES_WITH_SEMICOLON);
    }

    #[test]
    fn the_table_is_sorted_and_has_no_duplicate() {
        assert!(
            ENTITIES
                .windows(2)
                .all(|w| w[0].0.as_bytes() < w[1].0.as_bytes())
        );
    }

    #[test]
    fn the_longest_name_is_the_bound_of_the_lookup() {
        assert_eq!(
            ENTITIES.iter().map(|(name, _)| name.len()).max(),
            Some(LONGEST_NAME)
        );
    }

    #[test]
    fn no_entity_is_longer_than_its_characters() {
        for &(name, text) in &ENTITIES {
            assert!(text.len() <= name.len() + 2, "{name}");
        }
    }

    #[test_case("shy", "\u{AD}" ; "soft hyphen")]
    #[test_case("eacute", "\u{E9}" ; "accented letter")]
    #[test_case("commat", "@" ; "commercial at")]
    #[test_case("nvlt", "<\u{20D2}" ; "two characters nvlt")]
    #[test_case("bne", "=\u{20E5}" ; "two characters bne")]
    #[test_case("nGt", "\u{226B}" ; "nGt first character only")]
    #[test_case("nbsp", " " ; "nbsp keeps its ASCII result")]
    #[test_case("hyphen", "-" ; "hyphen keeps its ASCII result")]
    #[test_case("NonBreakingSpace", "\u{A0}" ; "NonBreakingSpace keeps the WHATWG result")]
    #[test_case("dash", "\u{2010}" ; "dash keeps the WHATWG result")]
    #[test_case("nLt", "\u{226A}" ; "nLt first character only")]
    #[test_case("CounterClockwiseContourIntegral", "\u{2233}" ; "the longest name")]
    fn a_table_entry(name: &str, expected: &str) {
        let index = ENTITIES
            .binary_search_by(|(entry, _)| entry.cmp(&name))
            .unwrap();
        assert_eq!(ENTITIES[index].1, expected);
    }

    #[test]
    fn every_name_of_the_table_decodes() {
        for &(name, text) in &ENTITIES {
            assert_eq!(decoded(&format!("&{name};")), text, "{name}");
        }
    }

    // --- 1.2 Percent-encoding ---

    #[test_case("a%40b", "a@b" ; "an at sign")]
    #[test_case("a%2eb", "a.b" ; "lowercase hex")]
    #[test_case("identit%C3%A9", "identit\u{E9}" ; "a multi-byte character")]
    #[test_case("%C3 x", "%C3 x" ; "a cut character")]
    #[test_case("%41%C3 x", "%41%C3 x" ; "a run that ends in a cut character stays whole")]
    #[test_case("%C3 a%40b", "%C3 a@b" ; "a bad run does not stop the next run")]
    #[test_case("100%", "100%" ; "a percent sign at the end")]
    #[test_case("%ZZ", "%ZZ" ; "no hex digits")]
    #[test_case("%4", "%4" ; "one hex digit")]
    #[test_case("%4 0", "%4 0" ; "a space inside the triplet")]
    #[test_case("a+b", "a+b" ; "a plus sign")]
    #[test_case("%2540", "%40" ; "a percent-encoded percent sign")]
    #[test_case("%26#64;", "&#64;" ; "a percent-encoded ampersand before an entity")]
    #[test_case("%%40", "%@" ; "a percent sign before a triplet")]
    fn percent_decoding(text: &str, expected: &str) {
        assert_eq!(decoded(text), expected);
    }

    // --- 1.3 Entities ---

    #[test_case("&#64;", "@" ; "decimal")]
    #[test_case("&#x40;", "@" ; "lowercase x")]
    #[test_case("&#X40;", "@" ; "uppercase x")]
    #[test_case("&#x4a;", "J" ; "lowercase hex digits")]
    #[test_case("&#00000000000000000064;", "@" ; "leading zeros")]
    #[test_case("&#x0000000000000040;", "@" ; "leading zeros in hex")]
    #[test_case("&#4294967360;", "&#4294967360;" ; "a value past 32 bits")]
    #[test_case("&#99999999999999999999999;", "&#99999999999999999999999;" ; "a value past 64 bits")]
    #[test_case("&#xD800;", "&#xD800;" ; "a surrogate")]
    #[test_case("&#x110000;", "&#x110000;" ; "past U+10FFFF")]
    #[test_case("&#x10FFFF;", "\u{10FFFF}" ; "the last scalar value")]
    #[test_case("&#0;", "\u{0}" ; "zero")]
    #[test_case("&#150;", "\u{96}" ; "a C1 number is not remapped")]
    #[test_case("&#173;", "\u{AD}" ; "a soft hyphen")]
    #[test_case("&#xE0069;", "\u{E0069}" ; "a tag character")]
    #[test_case("&#xFF49;", "\u{FF49}" ; "a full-width letter")]
    #[test_case("&#xFFFF;", "\u{FFFF}" ; "a noncharacter")]
    #[test_case("&shy;", "\u{AD}" ; "a named soft hyphen")]
    #[test_case("&eacute;", "\u{E9}" ; "a named accented letter")]
    #[test_case("&nvlt;", "<\u{20D2}" ; "two characters")]
    #[test_case("&nGt;", "\u{226B}" ; "nGt to its first character")]
    #[test_case("a&nbsp;b", "a b" ; "nbsp to a space")]
    #[test_case("a&#160;b", "a b" ; "160 to a space")]
    #[test_case("a&#xA0;b", "a b" ; "hex a0 to a space")]
    #[test_case("a&#XA0;b", "a b" ; "uppercase hex a0 to a space")]
    #[test_case("a&#xa0;b", "a b" ; "lowercase hex a0 to a space")]
    #[test_case("a&#000160;b", "a b" ; "160 with leading zeros to a space")]
    #[test_case("a&#x00A0;b", "a b" ; "hex a0 with leading zeros to a space")]
    #[test_case("a&hyphen;b", "a-b" ; "hyphen to a hyphen-minus")]
    #[test_case("a&NonBreakingSpace;b", "a\u{A0}b" ; "NonBreakingSpace to U+00A0")]
    #[test_case("a&#8208;b", "a\u{2010}b" ; "8208 to U+2010")]
    #[test_case("a&dash;b", "a\u{2010}b" ; "dash to U+2010")]
    #[test_case("a&#161;b", "a\u{A1}b" ; "161 is not a space")]
    #[test_case("&nLt;", "\u{226A}" ; "nLt to its first character")]
    #[test_case("&AMP;", "&" ; "an uppercase name of the list")]
    #[test_case("&Eacute;", "\u{C9}" ; "the case of a name decides")]
    #[test_case("&EACUTE;", "&EACUTE;" ; "a case not in the list")]
    #[test_case("&#64", "&#64" ; "a number without a semicolon")]
    #[test_case("a &amp b", "a &amp b" ; "a name without a semicolon")]
    #[test_case("&notaname;", "&notaname;" ; "an unknown name")]
    #[test_case("&#;", "&#;" ; "no digits")]
    #[test_case("&#x;", "&#x;" ; "no hex digits")]
    #[test_case("&#xG;", "&#xG;" ; "a letter that is not a hex digit")]
    #[test_case("&;", "&;" ; "no name")]
    #[test_case("&&amp;", "&&" ; "an ampersand before an entity")]
    #[test_case("&amp;#64;", "&#64;" ; "an encoded ampersand before an entity")]
    #[test_case("&#37;40", "%40" ; "an entity for a percent sign")]
    #[test_case("&#38;amp;", "&amp;" ; "a numeric ampersand before a name")]
    fn entity_decoding(text: &str, expected: &str) {
        assert_eq!(decoded(text), expected);
    }

    #[test]
    fn a_name_longer_than_any_in_the_list_stays() {
        let text = format!("&{};", "a".repeat(LONGEST_NAME + 1));
        assert!(decode(text.as_bytes()).is_none());
    }

    // --- 1.4 The edits ---

    #[test]
    fn each_character_of_a_percent_run_is_its_own_edit() {
        let d = decode(b"x%C3%A9%40y").unwrap();
        assert_eq!(d.view, "x\u{E9}@y".as_bytes());
        assert_eq!(d.edits, map(&[(1, 1, 2, 6), (3, 7, 1, 3)]));
        assert_eq!(d.edits.raw_range(1..3), 1..7);
        assert_eq!(d.edits.raw_range(2..3), 1..7);
        assert_eq!(d.edits.raw_range(3..4), 7..10);
    }

    #[test]
    fn an_entity_is_one_edit() {
        let d = decode(b"a&#64;b&commat;c").unwrap();
        assert_eq!(d.view, b"a@b@c");
        assert_eq!(d.edits, map(&[(1, 1, 1, 5), (3, 7, 1, 8)]));
        assert_eq!(d.edits.raw_range(1..2), 1..6);
    }

    #[test]
    fn a_two_character_entity_is_one_edit() {
        let d = decode(b"a&nvlt;b").unwrap();
        assert_eq!(d.view, "a<\u{20D2}b".as_bytes());
        assert_eq!(d.edits, map(&[(1, 1, 4, 6)]));
        // Its first character alone, and its second alone, name the whole
        // entity.
        assert_eq!(d.edits.raw_range(1..2), 1..7);
        assert_eq!(d.edits.raw_range(2..5), 1..7);
    }

    #[test]
    fn a_separator_in_the_same_run_stays_outside_the_span() {
        let text = format!("email%3A%20{}", percent_all(EMAIL));
        let d = decode(text.as_bytes()).unwrap();
        let view = format!("email: {EMAIL}");
        assert_eq!(d.view, view.as_bytes());
        let at = view.find(EMAIL).unwrap();
        assert_eq!(
            d.edits.raw_range(at..at + EMAIL.len()),
            "email%3A%20".len()..text.len()
        );
    }

    #[test]
    fn a_span_that_starts_with_an_entity_starts_at_its_ampersand() {
        let text = format!("x &#106;{}", &EMAIL[1..]);
        let d = decode(text.as_bytes()).unwrap();
        assert_eq!(d.view, format!("x {EMAIL}").as_bytes());
        assert_eq!(d.edits.raw_range(2..2 + EMAIL.len()), 2..text.len());
    }

    #[test_case(b"plain text with no percent sign and no ampersand" ; "no percent sign and no ampersand")]
    #[test_case(b"100% & %ZZ &#64 &amp &notaname; %C3 " ; "nothing that decodes")]
    #[test_case(b"" ; "empty")]
    fn no_copy_when_nothing_decodes(text: &[u8]) {
        assert!(decode(text).is_none());
    }

    #[test]
    fn invalid_utf8_is_copied_unchanged() {
        let d = decode(b"a\xff%40\xc3z").unwrap();
        assert_eq!(d.view, b"a\xff@\xc3z");
        assert_eq!(d.edits, map(&[(2, 2, 1, 3)]));
    }

    #[test]
    fn a_run_is_judged_by_its_own_bytes() {
        // A raw lead byte before `%A9` does not make the run UTF-8.
        assert!(decode(b"\xc3%A9").is_none());
    }

    /// A piece of input for the property tests: pieces of percent runs and
    /// entities, and bytes that are not valid UTF-8.
    fn piece() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            Just(b"%".to_vec()),
            Just(b"%4".to_vec()),
            Just(b"%40".to_vec()),
            Just(b"%C3".to_vec()),
            Just(b"%a9".to_vec()),
            Just(b"%F0%9F%98%80".to_vec()),
            Just(b"&".to_vec()),
            Just(b"&#".to_vec()),
            Just(b"&#x".to_vec()),
            Just(b"0000".to_vec()),
            Just(b"64".to_vec()),
            Just(b"1114111".to_vec()),
            Just(b"10FFFF".to_vec()),
            Just(b";".to_vec()),
            Just(b"nGt;".to_vec()),
            Just(b"nvlt;".to_vec()),
            Just(b"amp".to_vec()),
            Just(b"x".to_vec()),
            Just("\u{E9}".as_bytes().to_vec()),
            any::<u8>().prop_map(|b| vec![b]),
        ]
    }

    proptest! {
        /// The view is never longer than its input, and every edit maps a
        /// view range inside the input.
        #[test]
        fn the_view_is_never_longer_than_its_input(
            pieces in proptest::collection::vec(piece(), 0..24)
        ) {
            let text = pieces.concat();
            if let Some(d) = decode(&text) {
                prop_assert!(d.view.len() <= text.len());
                prop_assert_eq!(d.edits.raw_range(0..d.view.len()), 0..text.len());
            }
        }

        /// A view of valid UTF-8 is valid UTF-8.
        #[test]
        fn a_view_of_text_is_text(
            pieces in proptest::collection::vec(piece(), 0..24)
        ) {
            let text = pieces.concat();
            if std::str::from_utf8(&text).is_ok()
                && let Some(d) = decode(&text)
            {
                prop_assert!(std::str::from_utf8(&d.view).is_ok());
            }
        }
    }
}
