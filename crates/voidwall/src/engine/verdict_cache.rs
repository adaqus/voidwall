//! The verdict cache (`local-verdict-cache`): each guard's findings for a
//! request unit, kept so that a unit a client sends again is not scanned again.
//!
//! The key is a BLAKE3-256 hash of the unit (design D3). The entry holds, per
//! guard, the findings it returned for the unit, without any content: a kind,
//! a confidence, and a span relative to the unit or to one of its fragments
//! (D4). [`Lookup`] is one request's use of the cache: one read per unit
//! before the guards run, and one write per unit with new verdicts after.
//!
//! The key never leaves this module's types: it has no `Display`, its `Debug`
//! prints no hash byte, and nothing logs it, puts it in a metric, or returns
//! it. For a short unit, a reader of the key could find the content by
//! guessing.

use std::fmt;
use std::mem::size_of;
use std::sync::Arc;

use quick_cache::sync::Cache;
use quick_cache::{DefaultHashBuilder, OptionsBuilder, Weighter};

use super::finding::{Finding, FindingKind, Span};
use super::guard::Guard;
use super::unit::{Unit, UnitContent, UnitId, UnitKind};
use crate::config::VerdictCacheConfig;
use crate::error::Error;
use crate::structured::EditMap;

/// The selected guards of one message: each guard's index in the engine, the
/// guard, and the units it is planned to scan.
pub(super) type Plan<'a> = (usize, &'a dyn Guard, Vec<UnitId>);

// ---------------------------------------------------------------------------
// Key (design D3)
// ---------------------------------------------------------------------------

/// The cache key of one unit: BLAKE3-256, keyed with the cache's [`Secret`],
/// over a length-prefixed encoding of its kind and content. It leaves out the unit id, every fragment `offset`,
/// the route, and a header's name.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct UnitKey([u8; 32]);

/// Prints no hash byte: the key is a hash of content.
impl fmt::Debug for UnitKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UnitKey(..)")
    }
}

/// The random key of the hash, made once per cache. Without it, a reader of
/// process memory could find a short unit, such as a header that holds only an
/// SSN, by hashing every candidate.
#[derive(Clone)]
pub(crate) struct Secret([u8; 32]);

/// Prints no byte of the key.
impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

impl Secret {
    /// A new key from the operating system's random source.
    fn random() -> Result<Self, Error> {
        let mut key = [0; 32];
        getrandom::fill(&mut key).map_err(|e| {
            Error::Io(std::io::Error::other(format!(
                "no random key for the verdict cache: {e}"
            )))
        })?;
        Ok(Self(key))
    }

    /// The one fixed key of every test cache, so a test can compute a key.
    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self([7; 32])
    }
}

impl UnitKey {
    pub(crate) fn of(unit: &Unit, secret: &Secret) -> Self {
        let mut h = blake3::Hasher::new_keyed(&secret.0);
        h.update(&[kind_tag(unit.kind)]);
        match &unit.content {
            UnitContent::PlainText { bytes, edits } => {
                h.update(&[0]);
                bytes_field(&mut h, bytes);
                edits_field(&mut h, edits);
            }
            UnitContent::Structured { fragments } => {
                h.update(&[1]);
                number(&mut h, fragments.len());
                for fragment in fragments {
                    bytes_field(&mut h, fragment.context.as_bytes());
                    bytes_field(&mut h, fragment.value.as_bytes());
                    edits_field(&mut h, &fragment.escapes);
                    edits_field(&mut h, &fragment.view);
                }
            }
        }
        Self(*h.finalize().as_bytes())
    }
}

fn kind_tag(kind: UnitKind) -> u8 {
    match kind {
        UnitKind::Body => 0,
        UnitKind::UrlPath => 1,
        UnitKind::QueryString => 2,
        UnitKind::HeaderValue => 3,
    }
}

fn number(h: &mut blake3::Hasher, n: usize) {
    h.update(&(n as u64).to_le_bytes());
}

fn bytes_field(h: &mut blake3::Hasher, bytes: &[u8]) {
    number(h, bytes.len());
    h.update(bytes);
}

fn edits_field(h: &mut blake3::Hasher, edits: &EditMap) {
    let positions = edits.positions();
    number(h, positions.len());
    for edit in positions {
        for n in edit {
            number(h, n);
        }
    }
}

// ---------------------------------------------------------------------------
// Entry (design D4)
// ---------------------------------------------------------------------------

/// A kept span, in raw coordinates: relative to a plain-text unit, or to the
/// `offset` of one fragment of a structured unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeptSpan {
    Plain {
        start: usize,
        end: usize,
    },
    Fragment {
        index: usize,
        start: usize,
        end: usize,
    },
}

/// One kept finding. It holds no content and no unit id or guard name: those
/// come from the message that reads it.
#[derive(Debug, Clone, PartialEq)]
struct KeptFinding {
    kind: FindingKind,
    confidence: Option<f32>,
    span: Option<KeptSpan>,
}

impl KeptFinding {
    /// Keep `finding`, whose span is in raw coordinates, found in `unit`.
    /// `None` when a structured span lies in no fragment.
    fn keep(finding: &Finding, unit: &Unit) -> Option<Self> {
        let span = match (finding.span, &unit.content) {
            (None, _) => None,
            (Some(span), UnitContent::PlainText { .. }) => Some(KeptSpan::Plain {
                start: span.start,
                end: span.end,
            }),
            (Some(span), UnitContent::Structured { fragments }) => {
                // The last fragment that starts at or before the span, as in
                // `map_spans`.
                let index = fragments
                    .partition_point(|f| f.offset <= span.start)
                    .checked_sub(1)?;
                let offset = fragments[index].offset;
                Some(KeptSpan::Fragment {
                    index,
                    start: span.start - offset,
                    end: span.end - offset,
                })
            }
        };
        Some(Self {
            kind: finding.kind.clone(),
            confidence: finding.confidence,
            span,
        })
    }

    /// The finding this stands for in `unit`, reported by `guard`. A
    /// structured span is rebased onto the fragment's `offset` in this message;
    /// it is not mapped again.
    fn restore(&self, unit: &Unit, guard: &Arc<str>) -> Finding {
        let span = self.span.map(|span| match (span, &unit.content) {
            (KeptSpan::Plain { start, end }, _) => Span::new(start, end),
            (KeptSpan::Fragment { index, start, end }, content) => {
                // The key holds the shape of the unit, so the fragment is there.
                let offset = match content {
                    UnitContent::Structured { fragments } => fragments.get(index),
                    UnitContent::PlainText { .. } => None,
                }
                .map_or(0, |f| f.offset);
                Span::new(offset + start, offset + end)
            }
        });
        Finding {
            unit: unit.id,
            kind: self.kind.clone(),
            guard: guard.clone(),
            span,
            confidence: self.confidence,
        }
    }

    /// An estimate of the bytes this finding holds.
    fn weight(&self) -> u64 {
        (size_of::<Self>() + self.kind.as_str().len()) as u64
    }
}

/// The verdicts kept for one unit: each guard's findings, by its index in
/// the engine. An empty list is a verdict: the guard found nothing.
#[derive(Debug, Default)]
pub(crate) struct UnitEntry {
    verdicts: Vec<(usize, Arc<[KeptFinding]>)>,
}

impl UnitEntry {
    fn verdict(&self, guard: usize) -> Option<&[KeptFinding]> {
        self.verdicts
            .iter()
            .find(|(g, _)| *g == guard)
            .map(|(_, findings)| &findings[..])
    }

    /// An estimate of the bytes this entry holds, its key included.
    fn weight(&self) -> u64 {
        // The cache's own record of an entry, and the `Arc` header.
        const OVERHEAD: usize = 64;
        let pairs = self.verdicts.len() * size_of::<(usize, Arc<[KeptFinding]>)>();
        let findings: u64 = self
            .verdicts
            .iter()
            .flat_map(|(_, findings)| findings.iter())
            .map(KeptFinding::weight)
            .sum();
        (OVERHEAD + size_of::<UnitKey>() + size_of::<Self>() + pairs) as u64 + findings
    }
}

// ---------------------------------------------------------------------------
// The cache (design D6)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct EntryWeighter;

impl Weighter<UnitKey, Arc<UnitEntry>> for EntryWeighter {
    fn weight(&self, _key: &UnitKey, entry: &Arc<UnitEntry>) -> u64 {
        entry.weight()
    }
}

/// A bounded in-process store of unit entries, weighted by bytes. No TTL: an
/// entry cannot go stale while the process lives.
pub(crate) struct VerdictCache {
    cache: Cache<UnitKey, Arc<UnitEntry>, EntryWeighter>,
    secret: Secret,
}

impl VerdictCache {
    /// The cache `config` asks for, or `None` when it is off.
    /// Its key is new and random for each cache.
    pub(crate) fn from_config(config: &VerdictCacheConfig) -> Result<Option<Self>, Error> {
        if !config.enabled {
            return Ok(None);
        }
        Ok(Some(Self::with_capacity(
            config.max_size_mib.as_bytes(),
            Secret::random()?,
        )))
    }

    /// A cache that holds at most `bytes`, by the entries' estimated weight.
    pub(crate) fn with_capacity(bytes: u64, secret: Secret) -> Self {
        // No `estimated_items_capacity`: the library then sizes its shards
        // from the byte capacity, and shards start empty.
        let options = OptionsBuilder::new()
            .weight_capacity(bytes)
            .build()
            .expect("weight_capacity is set");
        Self {
            cache: Cache::with_options(
                options,
                EntryWeighter,
                DefaultHashBuilder::default(),
                Default::default(),
            ),
            secret,
        }
    }

    fn get(&self, key: &UnitKey) -> Option<Arc<UnitEntry>> {
        self.cache.get(key)
    }

    fn insert(&self, key: UnitKey, entry: UnitEntry) {
        self.cache.insert(key, Arc::new(entry));
    }

    #[cfg(test)]
    fn weight(&self) -> u64 {
        self.cache.weight()
    }

    #[cfg(test)]
    fn capacity(&self) -> u64 {
        self.cache.capacity()
    }
}

// ---------------------------------------------------------------------------
// Lookup counts (design D8)
// ---------------------------------------------------------------------------

/// The hits and misses of one guard in one message: one lookup per unit it
/// is interested in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardLookups {
    pub guard: Arc<str>,
    pub hits: u64,
    pub misses: u64,
}

/// The verdict cache lookups of one message, by guard. Empty for a response
/// and when the cache is off.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CacheLookups(Vec<GuardLookups>);

impl CacheLookups {
    pub fn iter(&self) -> impl Iterator<Item = &GuardLookups> {
        self.0.iter()
    }
}

#[cfg(test)]
impl From<Vec<GuardLookups>> for CacheLookups {
    fn from(lookups: Vec<GuardLookups>) -> Self {
        Self(lookups)
    }
}

// ---------------------------------------------------------------------------
// One request's use of the cache (design D1, D5)
// ---------------------------------------------------------------------------

/// One request's reads and writes. [`Lookup::read`] reads each planned unit
/// once and takes the units with a kept verdict out of each plan;
/// [`Lookup::keep`] records what a guard returned; [`Lookup::write`] inserts
/// each unit that has new verdicts.
pub(super) struct Lookup<'c> {
    cache: &'c VerdictCache,
    /// Per unit: its key and what the cache held, for a planned unit.
    read: Vec<Option<(UnitKey, Option<Arc<UnitEntry>>)>>,
    /// Per unit: the verdicts the guards returned in this message.
    new: Vec<Vec<(usize, Arc<[KeptFinding]>)>>,
    kept: Vec<Finding>,
    counts: CacheLookups,
}

impl<'c> Lookup<'c> {
    /// Key every planned unit, read each once, and split each plan: its
    /// units with a verdict from its guard become kept findings, and the
    /// plan keeps the rest. A plan left with no unit is dropped.
    pub(super) fn read(cache: &'c VerdictCache, units: &[Unit], plans: &mut Vec<Plan<'_>>) -> Self {
        let mut read: Vec<Option<(UnitKey, Option<Arc<UnitEntry>>)>> = vec![None; units.len()];
        for (_, _, selected) in plans.iter() {
            for id in selected {
                let slot = &mut read[id.index()];
                if slot.is_none() {
                    let key = UnitKey::of(&units[id.index()], &cache.secret);
                    *slot = Some((key, cache.get(&key)));
                }
            }
        }

        let mut kept = Vec::new();
        let mut counts = Vec::with_capacity(plans.len());
        for (index, guard, selected) in plans.iter_mut() {
            let name = guard.name();
            let before = selected.len();
            selected.retain(|id| {
                let entry = read[id.index()].as_ref().and_then(|(_, e)| e.as_ref());
                match entry.and_then(|e| e.verdict(*index)) {
                    Some(findings) => {
                        let unit = &units[id.index()];
                        kept.extend(findings.iter().map(|f| f.restore(unit, name)));
                        false
                    }
                    None => true,
                }
            });
            let misses = selected.len() as u64;
            counts.push(GuardLookups {
                guard: name.clone(),
                hits: before as u64 - misses,
                misses,
            });
        }
        plans.retain(|(_, _, selected)| !selected.is_empty());

        Self {
            cache,
            read,
            new: vec![Vec::new(); units.len()],
            kept,
            counts: CacheLookups(counts),
        }
    }

    /// The findings kept for this message, with this message's unit ids.
    pub(super) fn take_kept(&mut self) -> Vec<Finding> {
        std::mem::take(&mut self.kept)
    }

    pub(super) fn counts(&self) -> CacheLookups {
        self.counts.clone()
    }

    /// Record the verdict of guard `index`, which returned `batch` for
    /// `selected`, with its spans in raw coordinates. Every unit gets one,
    /// the empty ones too. A unit whose finding cannot be kept gets none.
    pub(super) fn keep(
        &mut self,
        index: usize,
        selected: &[UnitId],
        batch: &[Finding],
        units: &[Unit],
    ) {
        for id in selected {
            let unit = &units[id.index()];
            let findings: Option<Arc<[KeptFinding]>> = batch
                .iter()
                .filter(|f| f.unit == *id)
                .map(|f| KeptFinding::keep(f, unit))
                .collect();
            if let Some(findings) = findings {
                self.new[id.index()].push((index, findings));
            }
        }
    }

    /// Insert each unit that has new verdicts: what the cache held for it at
    /// the start, plus the new ones.
    pub(super) fn write(self) {
        for (read, new) in self.read.into_iter().zip(self.new) {
            let Some((key, entry)) = read else { continue };
            if new.is_empty() {
                continue;
            }
            let mut verdicts = entry.map(|e| e.verdicts.clone()).unwrap_or_default();
            verdicts.extend(new);
            self.cache.insert(key, UnitEntry { verdicts });
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use test_case::test_case;

    use super::*;
    use crate::structured::OwnedContextFragment;
    use crate::structured::json::flatten_json;

    fn plain(kind: UnitKind, text: &str) -> Unit {
        Unit {
            id: UnitId(0),
            kind,
            content: UnitContent::plain(Bytes::copy_from_slice(text.as_bytes())),
        }
    }

    fn structured(fragments: Vec<OwnedContextFragment>) -> Unit {
        Unit {
            id: UnitId(0),
            kind: UnitKind::Body,
            content: UnitContent::Structured { fragments },
        }
    }

    fn json(raw: &str) -> Unit {
        structured(flatten_json(raw.as_bytes()).unwrap())
    }

    fn fragment(context: &str, value: &str, offset: usize) -> OwnedContextFragment {
        OwnedContextFragment::plain(context.into(), value.into(), offset)
    }

    fn two_fragments() -> Vec<OwnedContextFragment> {
        vec![fragment("a", "first", 6), fragment("b", "second", 20)]
    }

    fn key(unit: &Unit) -> UnitKey {
        UnitKey::of(unit, &Secret::for_test())
    }

    // --- Key (2.2) ---

    #[test]
    fn the_same_unit_has_the_same_key() {
        assert_eq!(
            key(&structured(two_fragments())),
            key(&structured(two_fragments()))
        );
    }

    #[test]
    fn the_unit_kind_changes_the_key() {
        assert_ne!(
            key(&plain(UnitKind::UrlPath, "/a")),
            key(&plain(UnitKind::QueryString, "/a"))
        );
    }

    #[test]
    fn the_bytes_change_the_key() {
        assert_ne!(
            key(&plain(UnitKind::Body, "abc")),
            key(&plain(UnitKind::Body, "abd"))
        );
    }

    #[test]
    fn an_edit_changes_the_key() {
        let mut edited = plain(UnitKind::Body, "abc");
        let UnitContent::PlainText { edits, .. } = &mut edited.content else {
            unreachable!()
        };
        edits.push(1, 1, 0, 3);
        assert_ne!(key(&plain(UnitKind::Body, "abc")), key(&edited));
    }

    #[test]
    fn plain_text_and_a_fragment_of_the_same_text_differ() {
        assert_ne!(
            key(&plain(UnitKind::Body, "first")),
            key(&structured(vec![fragment("", "first", 0)]))
        );
    }

    #[test_case(|f| f[0].context = "c".into() ; "a context")]
    #[test_case(|f| f[1].value = "other".into() ; "a value")]
    #[test_case(|f| f[0].escapes.push(0, 0, 1, 6) ; "the escapes")]
    #[test_case(|f| f[1].view.push(0, 0, 0, 1) ; "the view")]
    #[test_case(|f| { f.pop(); } ; "the fragment count")]
    #[test_case(|f| f.swap(0, 1) ; "the fragment order")]
    fn a_fragment_field_changes_the_key(change: fn(&mut Vec<OwnedContextFragment>)) {
        let mut fragments = two_fragments();
        change(&mut fragments);
        assert_ne!(
            key(&structured(two_fragments())),
            key(&structured(fragments))
        );
    }

    #[test]
    fn the_length_prefix_keeps_two_values_apart() {
        let a = structured(vec![fragment("ab", "c", 0)]);
        let b = structured(vec![fragment("a", "bc", 0)]);
        assert_ne!(key(&a), key(&b));
    }

    #[test]
    fn a_json_unicode_escape_changes_the_key() {
        let raw = json(r#"{"a":"A"}"#);
        let escaped = json("{\"a\":\"\\u0041\"}");
        let (UnitContent::Structured { fragments: r }, UnitContent::Structured { fragments: e }) =
            (&raw.content, &escaped.content)
        else {
            unreachable!()
        };
        assert_eq!(r[0].value, e[0].value, "the value is the same");
        assert_ne!(key(&raw), key(&escaped));
    }

    #[test]
    fn the_unit_id_does_not_change_the_key() {
        let mut moved = plain(UnitKind::Body, "abc");
        moved.id = UnitId(7);
        assert_eq!(key(&plain(UnitKind::Body, "abc")), key(&moved));
    }

    #[test]
    fn a_message_moved_in_the_document_keeps_its_key() {
        // The same value with an escape, 40 bytes further into the document:
        // its offset moves, its maps are relative to the value and do not.
        let first = json(r#"{"messages":[{"content":"a\"b"}]}"#);
        let later =
            json(r#"{"model":"some-model-name-1234567890","messages":[{"content":"a\"b"}]}"#);
        let (UnitContent::Structured { fragments: f }, UnitContent::Structured { fragments: l }) =
            (&first.content, &later.content)
        else {
            unreachable!()
        };
        let content = |frags: &[OwnedContextFragment]| {
            frags
                .iter()
                .find(|f| f.context.ends_with("content"))
                .cloned()
                .unwrap()
        };
        let (f, l) = (content(f), content(l));
        assert_ne!(f.offset, l.offset);
        assert_ne!(f.escapes.positions().len(), 0, "the value holds an escape");
        assert_eq!(key(&structured(vec![f])), key(&structured(vec![l])));
    }

    #[test]
    fn the_header_name_is_not_in_the_key() {
        // A header unit carries no name: two headers with one value are one key.
        let a = plain(UnitKind::HeaderValue, "token");
        let b = plain(UnitKind::HeaderValue, "token");
        assert_eq!(key(&a), key(&b));
    }

    // --- The key leaves no trace (2.2a) ---

    #[test]
    fn the_key_debug_prints_no_hash_byte() {
        let k = key(&plain(UnitKind::Body, "abc"));
        let printed = format!("{k:?}");
        assert_eq!(printed, "UnitKey(..)");
        let hex: String = k.0.iter().map(|b| format!("{b:02x}")).collect();
        assert!(!printed.contains(&hex[..8]));
    }

    // --- Entry (2.3) ---

    fn round_trip(finding: Finding, stored_in: &Unit, read_in: &Unit) -> Finding {
        let kept = KeptFinding::keep(&finding, stored_in).unwrap();
        kept.restore(read_in, &Arc::from("g"))
    }

    #[test]
    fn a_plain_span_round_trips_onto_a_new_unit_id() {
        let stored = plain(UnitKind::Body, "mail a@b.co now");
        let mut read = stored.clone();
        read.id = UnitId(3);
        let f = Finding::spanned_with_confidence(UnitId(0), "EMAIL", "g", Span::new(5, 11), 0.5);
        let back = round_trip(f, &stored, &read);
        assert_eq!(back.unit, UnitId(3));
        assert_eq!(back.span, Some(Span::new(5, 11)));
        assert_eq!(back.kind.as_str(), "EMAIL");
        assert_eq!(back.confidence, Some(0.5));
        assert_eq!(&*back.guard, "g");
    }

    #[test]
    fn a_structured_span_follows_its_message_to_a_new_offset() {
        let stored = structured(two_fragments());
        let mut moved = two_fragments();
        for f in &mut moved {
            f.offset += 100;
        }
        let mut read = structured(moved);
        read.id = UnitId(2);
        // "cond" inside "second" at raw offset 20.
        let f = Finding::spanned(UnitId(0), "X", "g", Span::new(22, 26));
        let back = round_trip(f, &stored, &read);
        assert_eq!(back.unit, UnitId(2));
        assert_eq!(back.span, Some(Span::new(122, 126)));
    }

    #[test]
    fn a_span_less_finding_round_trips() {
        let stored = structured(two_fragments());
        let f = Finding::whole_unit(UnitId(0), "PROMPT_INJECTION", "g", 0.9);
        let back = round_trip(f, &stored, &stored);
        assert_eq!(back.span, None);
        assert_eq!(back.confidence, Some(0.9));
    }

    #[test]
    fn a_span_before_every_fragment_is_not_kept() {
        let stored = structured(two_fragments());
        let f = Finding::spanned(UnitId(0), "X", "g", Span::new(0, 2));
        assert!(KeptFinding::keep(&f, &stored).is_none());
    }

    // --- The cache (2.4) ---

    fn entry_with(findings: usize) -> UnitEntry {
        let kept = KeptFinding {
            kind: FindingKind::from("EMAIL"),
            confidence: None,
            span: Some(KeptSpan::Plain { start: 0, end: 1 }),
        };
        UnitEntry {
            verdicts: vec![(0, vec![kept; findings].into())],
        }
    }

    #[test]
    fn the_cache_stays_within_its_capacity_and_evicts() {
        let cache = VerdictCache::with_capacity(1 << 20, Secret::for_test());
        let count = (2 << 20) / entry_with(4).weight() as usize;
        let keys: Vec<UnitKey> = (0..count)
            .map(|i| key(&plain(UnitKind::Body, &i.to_string())))
            .collect();
        for k in &keys {
            cache.insert(*k, entry_with(4));
            assert!(cache.weight() <= cache.capacity());
        }
        // The policy keeps some early entries hot, so not every one is gone.
        let early_evicted = keys[..count / 2]
            .iter()
            .filter(|k| cache.get(k).is_none())
            .count();
        assert!(early_evicted > 0, "early entries are evicted");
    }

    #[test]
    fn the_cache_is_off_when_disabled() {
        let config = VerdictCacheConfig {
            enabled: false,
            ..VerdictCacheConfig::default()
        };
        assert!(VerdictCache::from_config(&config).unwrap().is_none());
        assert!(
            VerdictCache::from_config(&VerdictCacheConfig::default())
                .unwrap()
                .is_some()
        );
    }

    /// A key is keyed: the same unit under another secret is another key, and
    /// each cache built from config has a secret of its own.
    #[test]
    fn the_key_depends_on_a_random_secret_per_cache() {
        let unit = plain(UnitKind::HeaderValue, "123-45-6789");
        assert_ne!(
            UnitKey::of(&unit, &Secret::for_test()),
            UnitKey::of(&unit, &Secret([8; 32]))
        );
        let config = VerdictCacheConfig::default();
        let a = VerdictCache::from_config(&config).unwrap().unwrap();
        let b = VerdictCache::from_config(&config).unwrap().unwrap();
        assert_ne!(UnitKey::of(&unit, &a.secret), UnitKey::of(&unit, &b.secret));
        // Not the plain, unkeyed hash either.
        let mut plain_hash = blake3::Hasher::new();
        plain_hash.update(b"123-45-6789");
        assert_ne!(
            UnitKey::of(&unit, &a.secret).0,
            *plain_hash.finalize().as_bytes()
        );
    }

    #[test]
    fn debug_never_prints_the_secret() {
        assert_eq!(format!("{:?}", Secret::for_test()), "Secret(..)");
    }

    #[test]
    fn an_entry_weighs_its_findings() {
        assert!(entry_with(10).weight() > entry_with(1).weight());
        assert!(
            UnitEntry::default().weight() > 0,
            "an empty verdict is not free"
        );
    }

    // --- The key is never exposed (2.2a) ---

    #[derive(Clone, Default)]
    struct Logs(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Logs {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// verdict-cache, "A miss and a hit leave no key behind".
    #[tokio::test(flavor = "current_thread")]
    async fn a_miss_and_a_hit_leave_no_key_in_the_logs() {
        use crate::config::OnError;
        use crate::engine::test_guard::TestGuard;
        use crate::engine::{BlockPolicy, Direction, Engine, Units};

        let logs = Logs::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        let _default = tracing::subscriber::set_default(subscriber);

        let engine = Engine::with_guards(vec![Box::new(TestGuard::new("g", "EMAIL"))])
            .with_verdict_cache(1 << 20);
        let content = "the secret unit content";
        let message = || {
            let mut units = Units::new();
            units.push_body(UnitContent::text(content.into()));
            units.into_shared()
        };
        for _ in 0..2 {
            engine
                .guard(
                    message(),
                    &engine.select(None),
                    Direction::Request,
                    BlockPolicy::Never,
                    OnError::FailClose,
                )
                .await;
        }
        tracing::info!("a line, so the capture is known to work");

        let logged = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        assert!(logged.contains("the capture is known to work"), "{logged}");
        let key = key(&message()[0]);
        let hex: String = key.0.iter().map(|b| format!("{b:02x}")).collect();
        assert!(!logged.contains(&hex), "{logged}");
        assert!(!logged.contains(content), "{logged}");
    }
}
