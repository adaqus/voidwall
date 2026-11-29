/// Returns `true` if `bytes` contains any zero-width invisible character
/// (U+200B, U+200C, or U+200D).
fn has_zero_width(bytes: &[u8]) -> bool {
    bytes
        .windows(3)
        .any(|w| w[0] == 0xE2 && w[1] == 0x80 && matches!(w[2], 0x8B..=0x8D))
}

/// Normalises input for detection: strips zero-width invisible characters
/// (U+200B/C/D) that are inserted to break keyword and value patterns.
/// Returns `None` if the input holds none of them (fast path). Otherwise
/// returns `(normalised, offset_map)` where `offset_map[i]` maps normalised
/// byte position `i` to the corresponding original byte position.
///
/// It does not decode percent-encoding or HTML entities. The proxy decodes
/// them in body units before the scanner is called, and does not decode
/// them in the URL path, the query string or a header value.
pub(crate) fn decode_for_detection(input: &str) -> Option<(String, Vec<usize>)> {
    let bytes = input.as_bytes();
    if !has_zero_width(bytes) {
        return None;
    }

    let mut decoded = Vec::with_capacity(bytes.len());
    let mut offset_map = Vec::with_capacity(bytes.len() + 1);
    let mut i = 0;

    while i < bytes.len() {
        // Strip zero-width invisible characters inserted to evade detection.
        if bytes[i] == 0xE2
            && i + 2 < bytes.len()
            && bytes[i + 1] == 0x80
            && matches!(bytes[i + 2], 0x8B..=0x8D)
        {
            i += 3;
            continue;
        }
        offset_map.push(i);
        decoded.push(bytes[i]);
        i += 1;
    }
    offset_map.push(i);

    // Only whole three-byte characters were removed from valid UTF-8, so
    // the rest is valid UTF-8 too.
    let decoded = String::from_utf8(decoded).ok()?;
    Some((decoded, offset_map))
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_case::test_case;

    #[test]
    fn no_op_on_ascii() {
        assert!(decode_for_detection("hello world").is_none());
    }

    #[test]
    fn strips_zwsp() {
        let (s, map) = decode_for_detection("a\u{200B}b").unwrap();
        assert_eq!(s, "ab");
        assert_eq!(map[0], 0); // 'a' at original 0
        assert_eq!(map[1], 4); // 'b' at original 4 (after 3-byte ZWSP)
        assert_eq!(map[2], 5); // sentinel
    }

    #[test]
    fn strips_zwnj_and_zwj() {
        let (s, _) = decode_for_detection("x\u{200C}y\u{200D}z").unwrap();
        assert_eq!(s, "xyz");
    }

    #[test]
    fn preserves_other_multibyte() {
        // Cyrillic 'а' (U+0430 = D0 B0) should not be stripped.
        assert!(decode_for_detection("café").is_none());
        assert!(decode_for_detection("ex\u{0430}mple").is_none());
    }

    #[test_case("a%40b" ; "percent encoding")]
    #[test_case("%C3%A9" ; "multibyte percent encoding")]
    #[test_case("%C3X" ; "malformed percent sequence")]
    #[test_case("a&commat;b" ; "named entity")]
    #[test_case("a&#64;b" ; "numeric entity")]
    fn does_not_decode_percent_or_entities(input: &str) {
        assert!(decode_for_detection(input).is_none());
    }

    #[test]
    fn strips_zwsp_next_to_percent_and_entity() {
        let (s, map) = decode_for_detection("%40\u{200B}&#64;").unwrap();
        assert_eq!(s, "%40&#64;");
        assert_eq!(map[2], 2); // '0' of `%40`
        assert_eq!(map[3], 6); // '&' after the 3-byte ZWSP
    }

    #[test]
    fn has_zero_width_detection() {
        assert!(!has_zero_width(b"hello"));
        assert!(has_zero_width("a\u{200B}b".as_bytes()));
        assert!(has_zero_width("a\u{200C}b".as_bytes()));
        assert!(has_zero_width("a\u{200D}b".as_bytes()));
    }
}
