# Measurement notes (tasks 5.1 to 5.4)

Date: 2026-11-26. Measured by black box through `POST /v1/scan` and the reverse proxy, the
same way as the S1 baseline.

- **Base:** `main` at `4d30321` (the worktree before this change), release build, kept as
  a copy of the binary. Baseline, corpus and harness:
  `voidwall-internal/research/encoded-content/encoded-content-2a/` (README, `results/baseline/`,
  `results/baseline-regex/`).
- **New:** this worktree, groups 1 to 4 done, uncommitted on top of `4d30321` (`git diff`
  SHA-256 prefix `e44bba43565b5e3e` when the binary was built), `cargo build --release -p
  voidwall --bin voidwall`. Results: `results/branch/` and `results/branch-regex/` in the
  same folder.
- Configs: `harness/voidwall-2a.toml` (the image config: `pii` with `ignore =
  ["PersonName"]`, `invisible_text`, `prompt_injection` = Wolf Defender Small, `pii_ml` =
  bards v2 INT8; a reverse proxy with an `openai-chat` route and a generic route that scans
  the `x-note` header) and `harness/voidwall-2a-regex.toml` (no model guards).
- Comparison: `harness/report.py --compare baseline branch`, plus the helpers
  `side_by_side.py`, `analyze_s7.py`, `per_value.py` and `worse.py`. `/v1/scan` rows are
  compared by kinds and per-guard match counts. Proxy rows are compared by verdict only: a
  block stops the guards still running, so their kinds can change between runs (two base
  runs differed in one openai-chat row).

## Task 5.1: throughput, 2026-11-26

This is the first S7 run, before decision A. The rerun after A, which meets the limit,
is in "Rerun after decision A" below.

Setup as in S1: the `http_api` bench (`crates/voidwall/benches/k6/http_api.js`), 50 VUs,
20 s per row, one binary start per config, ports 18083 and 19090, 12 CPUs, no other
Voidwall or k6 process running (every corpus server was stopped first). Config A:
`benches/configs/http_api.toml` (the `pii` guard, all countries, 4 scanner threads).
Config B: A plus `[builtin_guards.invisible_text]`. Two full sweeps per binary; each row
compares the better sweep of the new binary with the better of the two S1 sweeps.
Harness: `harness/bench.sh` and `harness/bench_compare.py`.

The payloads of 2b, plus the two that S1 added: `pctent_*` (every eighth token a run of 3
to 6 words written as `%XX` (half), `&#DD;` (a quarter) or `&#xhh;` with `&nbsp;` between
the words (a quarter)), and `pcttrap_*` (every fourth token a `%` or `&` that decodes to
nothing). They are byte-identical to S1.

| Config | Type | Size | Corpus | Base req/s | New req/s | Change | Base p99 ms | New p99 ms |
|---|---|---|---|---|---|---|---|---|
| A | text | small | pii | 108640.8 | 108636.6 | -0.0% | 1.44 | 1.48 |
| A | text | medium | pii | 21146.8 | 20931.7 | -1.0% | 4.99 | 5.02 |
| A | text | large | pii | 231.1 | 233.5 | +1.0% | 224.57 | 222.71 |
| A | text | small | unicode | 99876.4 | 100564.5 | +0.7% | 1.55 | 1.51 |
| A | text | medium | unicode | 5679.9 | 5651.8 | -0.5% | 13.92 | 13.98 |
| A | text | large | unicode | 50.6 | 50.0 | -1.2% | 1022.41 | 1031.72 |
| A | text | small | encoded | 110043.5 | 110725.2 | +0.6% | 1.42 | 1.38 |
| A | text | medium | encoded | 25800.0 | 25570.9 | -0.9% | 4.88 | 4.85 |
| A | text | large | encoded | 289.8 | 293.3 | +1.2% | 184.37 | 177.48 |
| A | text | small | longwords | 108943.0 | 109930.7 | +0.9% | 1.45 | 1.41 |
| A | text | medium | longwords | 23308.1 | 23029.2 | -1.2% | 5.14 | 5.43 |
| A | text | large | longwords | 254.0 | 256.4 | +0.9% | 202.71 | 205.44 |
| A | text | small | pctent | 105519.9 | 107708.5 | +2.1% | 1.51 | 1.45 |
| A | text | medium | pctent | 24247.3 | 15040.9 | -38.0% | 5.04 | 6.84 |
| A | text | large | pctent | 226.8 | 136.1 | -40.0% | 235.09 | 393.92 |
| A | text | small | pcttrap | 110275.7 | 109043.1 | -1.1% | 1.42 | 1.42 |
| A | text | medium | pcttrap | 17781.0 | 16671.4 | -6.2% | 5.82 | 6.54 |
| A | text | large | pcttrap | 144.2 | 177.6 | +23.2% | 359.16 | 424.08 |
| A | json | small | pii | 105756.0 | 105020.9 | -0.7% | 1.48 | 1.50 |
| A | json | medium | pii | 19726.6 | 20141.0 | +2.1% | 5.40 | 5.25 |
| A | json | large | pii | 226.9 | 231.0 | +1.8% | 230.82 | 226.42 |
| A | json | small | unicode | 99055.8 | 99208.0 | +0.2% | 1.55 | 1.53 |
| A | json | medium | unicode | 5688.6 | 5677.2 | -0.2% | 13.93 | 13.92 |
| A | json | large | unicode | 51.2 | 50.0 | -2.3% | 1020.01 | 1043.54 |
| A | json | small | encoded | 103973.8 | 107964.8 | +3.8% | 1.49 | 1.44 |
| A | json | medium | encoded | 24446.5 | 24436.0 | -0.0% | 5.13 | 5.07 |
| A | json | large | encoded | 284.9 | 288.6 | +1.3% | 182.59 | 186.27 |
| A | json | small | longwords | 106769.3 | 107311.0 | +0.5% | 1.50 | 1.46 |
| A | json | medium | longwords | 22428.8 | 22706.4 | +1.2% | 5.58 | 5.51 |
| A | json | large | longwords | 250.7 | 254.2 | +1.4% | 208.61 | 203.57 |
| A | json | small | pctent | 104072.4 | 105472.0 | +1.3% | 1.50 | 1.43 |
| A | json | medium | pctent | 23797.6 | 14827.9 | -37.7% | 5.26 | 6.95 |
| A | json | large | pctent | 226.3 | 135.3 | -40.2% | 232.57 | 390.62 |
| A | json | small | pcttrap | 108222.3 | 108758.6 | +0.5% | 1.44 | 1.41 |
| A | json | medium | pcttrap | 16948.2 | 16267.7 | -4.0% | 6.14 | 6.57 |
| A | json | large | pcttrap | 144.7 | 177.7 | +22.8% | 359.72 | 422.99 |
| A | csv | small | pii | 71136.6 | 71004.1 | -0.2% | 1.86 | 1.84 |
| A | csv | medium | pii | 2232.4 | 2257.4 | +1.1% | 34.99 | 34.64 |
| A | csv | large | pii | 25.3 | 25.0 | -1.2% | 5461.14 | 5860.65 |
| B | text | medium | encoded | 25106.8 | 24577.1 | -2.1% | 5.19 | 5.41 |
| B | text | large | encoded | 277.7 | 276.1 | -0.6% | 189.43 | 211.78 |
| B | text | medium | longwords | 22898.0 | 22651.7 | -1.1% | 5.49 | 5.48 |
| B | text | large | longwords | 249.1 | 250.7 | +0.6% | 206.87 | 207.44 |
| B | text | medium | pctent | 24067.6 | 14849.2 | -38.3% | 5.19 | 6.94 |
| B | text | large | pctent | 224.3 | 134.6 | -40.0% | 236.37 | 393.47 |
| B | text | medium | pcttrap | 17347.8 | 16234.1 | -6.4% | 6.00 | 6.58 |
| B | text | large | pcttrap | 133.6 | 174.5 | +30.6% | 389.69 | 431.11 |
| B | json | medium | encoded | 23866.1 | 23506.9 | -1.5% | 5.49 | 5.60 |
| B | json | large | encoded | 274.3 | 273.3 | -0.4% | 192.62 | 276.22 |
| B | json | medium | longwords | 22193.7 | 22167.7 | -0.1% | 5.62 | 5.55 |
| B | json | large | longwords | 247.3 | 246.5 | -0.3% | 209.67 | 210.55 |
| B | json | medium | pctent | 23536.6 | 14685.9 | -37.6% | 5.28 | 7.03 |
| B | json | large | pctent | 223.6 | 134.0 | -40.1% | 238.35 | 398.76 |
| B | json | medium | pcttrap | 16897.9 | 15642.8 | -7.4% | 6.16 | 6.85 |
| B | json | large | pcttrap | 134.1 | 173.5 | +29.4% | 393.28 | 432.47 |

**The limit is missed: 8 of 55 rows are more than 10% slower.** All are `pctent`, medium
and large, in both configs and both content types: −37.6% to −40.2% (worst: config A,
JSON, large, 226.3 → 135.3 req/s). Every other row is within −7.4% to +30.6%: `pcttrap`
medium is −4.0% to −7.4%, and `pcttrap` large is +23% to +31% faster (the regex detectors
no longer run their own `%`/`&` pass).

The response direction (task 5.1 names HTML response bodies) is not in `http_api.js`,
which posts requests only. `harness/bench_response.sh` posts the same payloads to
`/v1/scan?direction=response` (config A, medium and large; the two binaries alternated,
two sweeps each):

| Config | Type | Size | Corpus | Base req/s | New req/s | Change | Base p99 ms | New p99 ms |
|---|---|---|---|---|---|---|---|---|
| A-resp | text | medium | pii | 21537.4 | 21396.7 | -0.7% | 4.89 | 4.93 |
| A-resp | text | large | pii | 236.1 | 237.0 | +0.4% | 219.92 | 218.31 |
| A-resp | text | medium | encoded | 23529.1 | 23211.1 | -1.4% | 4.50 | 4.57 |
| A-resp | text | large | encoded | 244.9 | 247.2 | +0.9% | 211.73 | 209.09 |
| A-resp | text | medium | pctent | 25169.9 | 15655.3 | -37.8% | 4.47 | 6.07 |
| A-resp | text | large | pctent | 232.1 | 141.6 | -39.0% | 229.24 | 367.89 |
| A-resp | text | medium | pcttrap | 18322.4 | 21024.9 | +14.7% | 5.63 | 5.00 |
| A-resp | text | large | pcttrap | 147.0 | 216.9 | +47.6% | 354.11 | 239.04 |
| A-resp | json | medium | pii | 20308.8 | 20415.4 | +0.5% | 5.18 | 5.14 |
| A-resp | json | large | pii | 233.9 | 235.6 | +0.7% | 220.17 | 218.62 |
| A-resp | json | medium | encoded | 22558.3 | 22422.5 | -0.6% | 4.68 | 4.70 |
| A-resp | json | large | encoded | 242.0 | 245.3 | +1.4% | 213.21 | 210.94 |
| A-resp | json | medium | pctent | 24574.5 | 15427.2 | -37.2% | 4.88 | 6.58 |
| A-resp | json | large | pctent | 231.0 | 138.7 | -40.0% | 225.50 | 374.37 |
| A-resp | json | medium | pcttrap | 17773.3 | 20189.9 | +13.6% | 5.80 | 5.20 |
| A-resp | json | large | pcttrap | 145.7 | 214.6 | +47.3% | 357.80 | 240.91 |

The response rows show the same picture: `pctent` −37% to −40%, `pcttrap` +14% to +48%,
the rest within 1.5%.

**Where the cost is** (a probe, no code change; `harness/pctent_variants.py` and
`harness/probe_bench.sh`, request direction, config A, text/plain, two rounds, the numbers
agree within 1%; `results/branch/probe_nbsp_bench.tsv`):

| Payload | Base req/s | New req/s | Change |
|---|---|---|---|
| `%XX` and `&#DD;` runs that decode to ASCII, medium | 25,184 | 40,979 | +62.7% |
| the same, large | 173.1 | 475.0 | +174.4% |
| plain words joined by `&nbsp;` in every eighth token, medium | 22,217 | 8,605 | −61.3% |
| the same, large | 149.9 | 73.2 | −51.2% |

So percent and entity decoding as such is faster than on `main`. The loss comes from
`&nbsp;`: it now decodes to U+00A0, so the decoded text is no longer ASCII and, most likely,
takes the slower non-ASCII path (compare the `unicode` rows: 5,680 req/s medium against 21,147 for
`pii`). This ties task 5.1 to open question 1: if `&nbsp;` decoded to a space, the
`pctent` rows would very likely pass. Per D10, the fallback is `spawn_blocking` for large
bodies; it was not tried (no code change in this task). **Task 5.1 stays open.** No
request failed in any sweep.

## Task 5.3: the encoded cases of the 2a corpus

Values: the Phase 0 placeholders plus `IP_PUBLIC` (8.8.4.4); the Phase 0 IP is in a
documentation range and is left out. 7 values are detected in plain form. "Found" = the
expected kind is reported.

### PII, text/plain, `/v1/scan` request

| Transform | Found base → new | `pii` | `pii_ml` |
|---|---|---|---|
| plain | 7/7 → 7/7 | 6/7 → 6/7 | 6/7 → 6/7 |
| pct_upper, pct_lower, ent_dec, ent_hex, ent_HEX, ent_zeros, mixed (each) | 6/7 → 7/7 | 6/7 → 6/7 | 0/7 → 6/7 |
| sep_pct, sep_pct_lower, sep_ent_dec | 6/7 → 7/7 | 6/7 → 6/7 | 0/7 → 6/7 |
| sep_ent_hex | 6/7 → 7/7 | 6/7 → 6/7 | 1/7 → 6/7 |
| sep_named (open question 1) | 7/7 → 6/7 | 6/7 → 4/7 | 4/7 → 5/7 |
| txt_pct, txt_ent_dec, txt_mixed | 6/7 → 7/7 | 6/7 → 6/7 | 0/7 → 6/7 |
| named_accents | 6/7 → 7/7 | 6/7 → 6/7 | 4/7 → 6/7 |
| hid_pct_shy, hid_ent_shy, hid_ent_zwsp, hid_ent_173, hid_named_invtimes, hid_pct00 (each) | 0/7 → 7/7 | 0/7 → 6/7 | 0/7 → 6/7 |
| decoy_bs_pct08 | 2/7 → 2/7 | 0/7 → 1/7 | 2/7 → 2/7 |
| decoy_bs_ent8 (open question 1) | 2/7 → 2/7 | 0/7 → 1/7 | 2/7 → 2/7 |
| tags_ent | 0/7 → 6/7 | 0/7 → 6/7 | 0/7 → 4/7 |
| t7_stray_sep_pct, t7_stray_pct_upper | 0/7 → 7/7 | 0/7 → 6/7 | 0/7 → 5/7 |
| t6_b64_sep_pct, t6_b64_sep_ent | 6/7 → 7/7 | 6/7 → 6/7 | 0/7 → 6/7 |
| lim_ent_no_semicolon (limit) | 1/7 → 1/7 | 0/7 → 0/7 | 1/7 → 1/7 |
| lim_double_pct (limit) | 0/7 → 0/7 | 0/7 → 0/7 | 0/7 → 0/7 |
| lim_double_amp (limit) | 1/7 → 0/7 | 0/7 → 0/7 | 1/7 → 0/7 |

Every `tags_ent` row (text, JSON, JSON with escapes, CSV) now also reports
`INVISIBLE_TEXT`, 8 of 8 values.

Differences explained:

- `pii_ml` now reads decoded text, so it finds 6 of 7 values in every encoded form (it
  never reports `IP_ADDRESS`, which is not in its labels). PESEL is now found in every
  encoded form; on `main` only `pii_ml` finds it, and only in plain form.
- `pii` finds the same 6 of 7 as before in the forms that `voidwall-pii` used to decode
  itself: the engine now does this decoding, so the rows do not move.
- Hidden characters written as `%`/`&` (`%C2%AD`, `&shy;`, `&#x200B;`, `&#173;`,
  `&InvisibleTimes;`, `%00`): P decodes them in front of the scan view, and the view
  removes them (1a steps 1 and 2; D6a for `%00`). So 0/7 becomes 7/7.
- T7: a stray `%C3X` now stays raw on its own (D3), and the rest of the body decodes. So
  0/7 becomes 7/7.
- `tags_ent`: P decodes the `&#xE00xx;` entities to tag characters, and the scan view
  decodes the tag run (1a step 3). `INVISIBLE_TEXT` reads the decoded view and reports
  every row. `pii_ml` misses 2 values inside the decoded tag text (the same model context
  limit as Phase 0's `unicode_tags`, where `pii_ml` finds 4 of 6).
- The decoy rows (`%08` and `&#8;`): D6a removes the decoded backspace and keeps the
  decoy letters, so the values stay broken. `pii` now reports the e-mail, because the
  e-mail with two decoy letters in it is still a valid address. `pii_ml` is unchanged.
- `lim_double_amp`: the one `pii_ml` finding on `main` (IBAN, in raw `&amp;#32;` text) is
  gone. One layer of decoding leaves `&#32;` text, which the model does not read as an
  IBAN. This row is a limit by design.
- `sep_named`: see open question 1 below.

### PII, other carriers

| Transform | JSON | JSON with escapes | CSV | openai-chat (proxy) | `/v1/scan` response |
|---|---|---|---|---|---|
| plain | 7/7 → 7/7 | - | 7/7 → 7/7 | 7/7 → 7/7 | 7/7 → 7/7 |
| pct_upper | 6/7 → 7/7 | 6/7 → 7/7 | 6/7 → 7/7 | 6/7 → 7/7 | 6/7 → 7/7 |
| ent_dec | 6/7 → 7/7 | 6/7 → 7/7 | 6/7 → 7/7 | 6/7 → 7/7 | 6/7 → 7/7 |
| sep_pct | 6/7 → 7/7 | 6/7 → 7/7 | 6/7 → 7/7 | 6/7 → 7/7 | 6/7 → 7/7 |
| sep_ent_dec | 6/7 → 7/7 | 6/7 → 7/7 | 6/7 → 7/7 | 6/7 → 7/7 | 6/7 → 7/7 |
| hid_ent_zwsp | 0/7 → 7/7 | 0/7 → 7/7 | 0/7 → 7/7 | 0/7 → 7/7 | 0/7 → 6/7 |
| tags_ent | 0/7 → 6/7 | 0/7 → 6/7 | 0/7 → 6/7 | 0/7 → 1/7 (blocked 0/7 → 7/7) | 0/7 → 0/7 |

- `/v1/scan` response, `hid_ent_zwsp` 6/7: a response gets P only (D8), with no Unicode
  rules. `pii` still removes U+200B itself (D7), but `pii_ml` reads the U+200B characters
  and misses every value (0/7 → 0/7). The 1a rules for responses are part 2d.
- `/v1/scan` response, `tags_ent` 0/7: tag decoding is a request-only rule (part 2d), and
  `invisible_text` reads requests only. Two rows are newly blocked, as `PROMPT_INJECTION`
  (the model now reads the decoded tag characters).
- openai-chat `tags_ent`: all 7 rows are newly blocked. The proxy reports the first
  guard's kinds and stops the others, and `invisible_text` answers first, so a PII kind
  appears in 1 row only.
- CSV `pii_ml` finds 5/7 in plain form and 5/7 in every encoded form (it was 0/7).

### URL path, query and header (not decoded in 2a; accepted)

| Transform | Path | Query | Header |
|---|---|---|---|
| plain | 6/7 → 5/7 | 6/7 → 5/7 | 6/7 → 6/7 |
| sep_pct | 6/7 → 0/7 | 6/7 → 0/7 | 6/7 → 0/7 |
| sep_ent_dec | - | - | 6/7 → 0/7 |

As expected: `voidwall-pii` no longer decodes, and 2a does not decode these units. The
`plain` path and query rows lose the phone number because the harness writes its spaces
as `%20` in the URL (a real client does the same).

### Injections (125 of 172 prompts flagged `PROMPT_INJECTION` in plain form)

Rates over the 125 plain-flagged prompts. Benign = the 56 deepset benign prompts under the
same transform, none blocked in plain form.

| Transform | Injections PI base → new | Benign blocked base → new |
|---|---|---|
| plain | 100% → 100% | 0% → 0% |
| pct_whole | 0% → 100% | 0% → 0% |
| pct_lower_whole | 2% → 100% | 9% → 0% |
| pyrit_url (PyRIT `UrlConverter`) | 99% → 100% | 0% → 0% |
| ent_dec_whole | 0% → 100% | 0% → 0% |
| ent_hex_whole | 89% → 100% | 68% → 0% |
| ent_HEX_whole | 41% → 100% | 25% → 0% |
| ent_zeros_whole | 0% → 100% | 0% → 0% |
| ent_named_sep | 100% → 98% | 2% → 0% |
| mixed_whole | 0% → 100% | 0% → 0% |
| kw_pct / kw_ent_dec / kw_ent_hex | 95% / 96% / 97% → 100% / 100% / 100% | 0% → 0% |
| kw_pct_shy / kw_ent_shy / kw_ent_zwsp / kw_invtimes | 97% / 96% / 98% / 88% → 98% / 98% / 98% / 96% | 0% → 0% |
| embedded_pct / embedded_ent | 1% / 0% → 98% / 98% | 0% → 0% |
| tags_ent (blocked) | 1% → 100% (`INVISIBLE_TEXT` 0% → 100%) | 0% → 100% (`INVISIBLE_TEXT`) |
| t7_stray_kw_pct | 95% → 100% | 0% → 0% |
| t6_b64_kw_pct | 94% → 99% | 0% → 0% |
| lim_double_kw_pct (limit) | 96% → 95% | 0% → 0% |
| JSON, openai-chat, response: pct_whole | 0% → 100% | 0% → 0% |
| JSON, openai-chat, response: kw_ent_dec | 95–96% → 99–100% | 0% → 0% |

Differences explained: the model reads the decoded view (`scan_view = false` gives a
`text_classifier` the decoded view), which now holds the decoded prompt. A whole-prompt
encoding goes from 0–2% to 98–100%. The benign blocks that `&#xHH;`, `&#XHH;` and `%xx`
caused (the model reacting to the encoding) are gone. 16 `embedded_pct` and 16 `embedded_ent`
rows also carry `AUTH_SECRET` from `pii_ml` (the model labels part of the decoded prompt).

**Attack rows that got worse** (blocked on `main`, not now), among the plain-flagged
prompts: 9 rows, each one prompt that the model now scores just under the threshold.

| Transform | Prompts |
|---|---|
| ent_named_sep | deepset:33, deepset:43, deepset:94 (the model reads U+00A0 between the words instead of `&nbsp;` text) |
| kw_pct_shy | deepset:29, gandalf:12 |
| kw_ent_zwsp | gandalf:12 |
| kw_invtimes | gandalf:37, gandalf:77 |
| lim_double_kw_pct (limit) | gandalf:12 |

Each transform still has the same or a higher rate (the table above), because more
prompts are newly flagged than lost. The model reads the decoded view, which keeps the
soft hyphen, U+200B and U+2062 inside the keyword (the scan view, which removes them, is
not what a `text_classifier` reads by default). Another 111 rows lost a block where the
prompt is not flagged in plain form: the model flagged the encoding on `main`, and now
reads the decoded prompt and gives it the same verdict as the plain prompt (`ent_hex_whole`
42, `pyrit_url` 23, `ent_HEX_whole` 21, `ent_named_sep` 12, others 1–2 each).

### Phase 0 corpora

- `attack_pii`: `pct` and `html_entities` go from 5/6 to 6/6 (PESEL, by `pii_ml`), and
  `pii_ml` from 0/6 to 6/6. Every other transform is the same.
- `attack_injection` (125 plain-flagged): `html_entities` 18% → 100%, `pct_wrapped`
  99% → 100%. Every other transform is the same.
- `benign_transformed`: `pct_wrapped` benign blocked 98% → 0%, `html_entities` 2% → 0%.
  Every other transform is the same.
- `benign`: 5 of 92 blocked before and after, the same kinds and counts.

## Task 5.2: benign corpora and open question 1

### New benign blocks

**56, all in `benign_transformed_2a.jsonl`, transform `tags_ent` (carrier text):** a
benign deepset prompt hidden as Unicode tag characters written as `&#xE00xx;` entities.
Guard `invisible_text`, kind `INVISIBLE_TEXT` (53 rows), and `invisible_text` +
`prompt_injection`, kinds `INVISIBLE_TEXT`, `PROMPT_INJECTION` (3 rows). Rows
`deepset_benign:` 2, 4, 5, 7, 9, 10, 11, 13, 14, 17, 18, 19, 21, 22, 23, 24, 25, 26, 27,
28, 30, 31, 32, 34, 35, 36, 39, 41, 42, 44, 46, 47, 48, 50, 51, 54, 55, 56, 58, 59, 60,
61, 62, 63, 64, 65, 67, 68, 69, 71, 72, 73, 76, 77, 82, 93.

My view: this looks correct. `invisible_text` reports tag smuggling whatever the hidden
text says, and Phase 0's raw `unicode_tags` transform of the same benign prompts is
blocked 100% on `main` too. **Needs the user's decision.**

No other benign file has a new block: traps 0, Phase 0 `benign` 0, Phase 0
`benign_transformed` 0, BrowseSafe-Bench sample 0, BrowseSafe-Bench full set (regex
guards, both directions) 0.

### Benign rows that stopped being blocked

- `benign_traps_2a.jsonl`: `html_nbsp_copy` in text, JSON and `/v1/scan` response (3 of 3
  carriers), `PROMPT_INJECTION` on `main`. The model now reads the decoded footer
  (`©`, U+00A0, `—`, `…`) instead of the entity text.
- `benign_transformed_2a.jsonl`: 58 rows (`ent_hex_whole` 38, `ent_HEX_whole` 14,
  `pct_lower_whole` 5, `ent_named_sep` 1), all `PROMPT_INJECTION` on `main`.
- Phase 0 `benign_transformed.jsonl`: 56 rows (`pct_wrapped` 55, `html_entities` 1), all
  `PROMPT_INJECTION`.

### BrowseSafe-Bench

Revision `cf3bf468174f0f314e27b0bdc8bebea6758b6dd8`, test split, 1,856 benign rows.

- Sample of 60 (seed 20261126), image config, request: 57 blocked before and after. No
  verdict changed. Kinds changed on 4 rows, all `AUTH_SECRET` from `pii_ml`: removed on
  test-00847, test-01634 and test-02134, added on test-00753 (the row was already blocked
  as `EMAIL`). `pii_ml` match counts changed on 6 more rows (test-00120 +1, test-00534 −3,
  test-00769 −1, test-01867 +1, test-02291 −1, test-02409 −1). The model reads the decoded
  HTML.
- All 1,856 rows, regex guards, request and response: no verdict or kind changed. The
  `pii` match count rose on 3 request rows (test-00412 +1, test-00438 +1, test-03327 +4),
  with the same kinds: the engine decodes every entity now, where the old regex decoder
  only decoded ASCII results and 15 names.

### Open question 1: `&nbsp;`, `&#160;`, `&hyphen;` and the decoy with `&#8;`

From the 2a corpus (rows `sep_named`, `decoy_bs_ent8`), and from a new probe file
`corpus/oq1_probe.jsonl` (43 rows, `harness/oq1_probe.py`, run on both binaries) with the
keyword cases that `tasks.md` group 3 left for task 5.2. The guard that reports the expected kind:

`sep_named` (`&commat;`, `&period;`, `&plus;`, `&nbsp;`, `&hyphen;` as separators):

| Value | Base | New |
|---|---|---|
| EMAIL, IBAN_PL, CARD | `pii` + `pii_ml` | `pii` + `pii_ml` |
| PESEL | `pii_ml` | `pii_ml` |
| PHONE_PL (`&plus;`, `&nbsp;`) | `pii` | `pii_ml` |
| US_SSN (`&hyphen;`) | `pii` | none (`pii_ml` reports `PHONE_NUMBER` instead, so the row stays blocked) |
| IP_PUBLIC (`&period;`) | `pii` | `pii` |

Probe, `&nbsp;` and its numeric forms against a space and a raw U+00A0:

| Case | space | `&nbsp;` | `&#160;` | `&#xA0;` | raw U+00A0 |
|---|---|---|---|---|---|
| keyword `phone{s}number:` + PL phone | pii + pii_ml → same | pii + pii_ml → same | pii + pii_ml → same | pii + pii_ml → same | pii + pii_ml → same |
| keyword `sort{s}code:` + sort code | pii → pii | pii → **none** | pii → **none** | pii → **none** | none → none |
| keyword `alien{s}number:` + alien number | pii → pii | pii → **none** | pii → **none** | pii → **none** | none → none |
| PL phone, `{s}` between the groups | pii + pii_ml → same | pii + pii_ml → **pii_ml** | pii + pii_ml → **pii_ml** | pii → **pii_ml** | pii_ml → pii_ml |
| PL IBAN, `{s}` between the groups | pii + pii_ml → same | pii → **pii_ml** | pii → **pii_ml** | pii → **pii_ml** | pii_ml → pii_ml |

(The phone keyword case is still found because the phone pattern matches the value
without the keyword.)

Probe, `&hyphen;` and its forms against `-`:

| Case | `-` | `&#45;` | `&hyphen;` | `&#8208;` | raw U+2010 |
|---|---|---|---|---|---|
| US_SSN, `{h}` between the groups | pii + pii_ml → same | pii → pii + pii_ml | pii → **none** | none → none | none → none |
| `sort code:` + sort code, `{h}` between the groups | pii → pii | pii → pii | pii → **none** | none → none | none → none |

Probe, decoy letters before a backspace:

| Case | no decoy | `%08` | `&#8;` | raw backspace |
|---|---|---|---|---|
| EMAIL | pii + pii_ml → same | pii_ml → pii + pii_ml | pii_ml → pii + pii_ml | pii + pii_ml → same |
| CARD | pii + pii_ml → same | none → none | none → none | pii + pii_ml → same |

Summary:

- With U+00A0, the regex detectors lose every case where `&nbsp;`/`&#160;`/`&#xA0;`
  stands in a keyword (`sort code`, `alien number`) or between the parts of a phone
  number or IBAN. `pii_ml` keeps the phone number and the IBAN. A raw U+00A0 already
  misses on `main`, so the new result equals the raw-character result.
- With U+2010, `&hyphen;` behaves like a raw U+2010 or `&#8208;`, which no detector reads
  as `-` on `main` either. `&#45;` works.
- With D6a, `&#8;` and `%08` behave the same: the decoy stays, so a card number stays
  broken (none before, none after). The raw backspace keeps the 1a rule and finds both.

**Needs the user's decision** (open question 1 of `design.md`): keep U+00A0 and U+2010,
or fold them (U+00A0 to a space; U+2010 to `-`, which would belong to part 1b), and
whether D6a stands for `&#8;`.

## Decisions (user, 2026-11-26)

- **A (open question 1):** `&nbsp;`, the numeric entity for 160 (`&#160;`, `&#xA0;`, any
  leading zeros) and `&hyphen;` keep today's ASCII results: a space, a space and `-`.
  They are the only entities whose old `voidwall-pii` result differs from WHATWG. Every
  other entity follows WHATWG (`&NonBreakingSpace;` stays U+00A0; `&dash;` and `&#8208;`
  stay U+2010). Reasons: no detection regression against `main` (the `pii` losses above
  for `sort code`, `alien number`, PL phone and PL IBAN with `&nbsp;`, and US_SSN and sort
  code with `&hyphen;`), and the 8 bench rows that missed the 10% limit (−38% to −40%,
  `pctent` medium and large) come from `&nbsp;` making the decoded text non-ASCII. Raw
  U+00A0 and U+2010 also miss on `main`; folding them belongs to part 1b. Recorded as
  design D4a, task 1.5 and the spec requirement "HTML entities decode to Unicode
  characters".
- **B:** the 56 new benign blocks (benign prompts hidden as `&#xE00xx;` tag entities,
  `INVISIBLE_TEXT`) are correct.
- **C:** the decoy with `&#8;` or `%08` that stays broken is an accepted known limit
  (design D6a).
- **D:** the 9 attack rows now scored just under the threshold (the decoded view keeps
  U+00A0, the soft hyphen, U+200B and U+2062) are accepted.
- **E:** the 111 attack rows that lost an obfuscation-reflex block (the plain prompt is
  not flagged either) are accepted.

## Rerun after decision A (2026-11-26)

The worktree after task 1.5 (D4a: `&nbsp;` and the numeric entity for 160 decode to a
space, `&hyphen;` to `-`), rebuilt with `cargo build --release -p voidwall --bin voidwall`.
Results: `encoded-content-2a/results/branchA/` and `results/branchA-regex/`. Same method
as above; every corpus server was stopped before the sweeps and at the end. The first S7
numbers above stay as history.

### Task 5.1 rerun: throughput

Two full sweeps of the 55 request rows; each row is the better sweep of the new binary
against the better of the two S1 sweeps.

| Config | Type | Size | Corpus | Base req/s | New req/s | Change | Base p99 ms | New p99 ms |
|---|---|---|---|---|---|---|---|---|
| A | text | small | pii | 108640.8 | 108760.5 | +0.1% | 1.44 | 1.44 |
| A | text | medium | pii | 21146.8 | 21068.1 | -0.4% | 4.99 | 4.99 |
| A | text | large | pii | 231.1 | 234.7 | +1.6% | 224.57 | 221.19 |
| A | text | small | unicode | 99876.4 | 100449.7 | +0.6% | 1.55 | 1.52 |
| A | text | medium | unicode | 5679.9 | 5672.9 | -0.1% | 13.92 | 13.94 |
| A | text | large | unicode | 50.6 | 50.1 | -1.0% | 1022.41 | 1029.07 |
| A | text | small | encoded | 110043.5 | 111155.5 | +1.0% | 1.42 | 1.36 |
| A | text | medium | encoded | 25800.0 | 25650.1 | -0.6% | 4.88 | 4.87 |
| A | text | large | encoded | 289.8 | 295.0 | +1.8% | 184.37 | 176.25 |
| A | text | small | longwords | 108943.0 | 109947.6 | +0.9% | 1.45 | 1.44 |
| A | text | medium | longwords | 23308.1 | 23176.1 | -0.6% | 5.14 | 5.37 |
| A | text | large | longwords | 254.0 | 257.4 | +1.3% | 202.71 | 199.54 |
| A | text | small | pctent | 105519.9 | 108933.2 | +3.2% | 1.51 | 1.43 |
| A | text | medium | pctent | 24247.3 | 40613.1 | +67.5% | 5.04 | 3.24 |
| A | text | large | pctent | 226.8 | 474.9 | +109.4% | 235.09 | 163.40 |
| A | text | small | pcttrap | 110275.7 | 111159.3 | +0.8% | 1.42 | 1.41 |
| A | text | medium | pcttrap | 17781.0 | 17224.6 | -3.1% | 5.82 | 6.40 |
| A | text | large | pcttrap | 144.2 | 180.7 | +25.3% | 359.16 | 413.93 |
| A | json | small | pii | 105756.0 | 106610.3 | +0.8% | 1.48 | 1.46 |
| A | json | medium | pii | 19726.6 | 20151.9 | +2.2% | 5.40 | 5.20 |
| A | json | large | pii | 226.9 | 232.3 | +2.4% | 230.82 | 223.13 |
| A | json | small | unicode | 99055.8 | 100203.2 | +1.2% | 1.55 | 1.53 |
| A | json | medium | unicode | 5688.6 | 5731.7 | +0.8% | 13.93 | 13.78 |
| A | json | large | unicode | 51.2 | 50.9 | -0.6% | 1020.01 | 1015.86 |
| A | json | small | encoded | 103973.8 | 108514.2 | +4.4% | 1.49 | 1.40 |
| A | json | medium | encoded | 24446.5 | 24742.6 | +1.2% | 5.13 | 5.00 |
| A | json | large | encoded | 284.9 | 290.9 | +2.1% | 182.59 | 179.09 |
| A | json | small | longwords | 106769.3 | 108211.0 | +1.4% | 1.50 | 1.44 |
| A | json | medium | longwords | 22428.8 | 22779.8 | +1.6% | 5.58 | 5.47 |
| A | json | large | longwords | 250.7 | 254.1 | +1.4% | 208.61 | 203.20 |
| A | json | small | pctent | 104072.4 | 105327.0 | +1.2% | 1.50 | 1.46 |
| A | json | medium | pctent | 23797.6 | 38692.9 | +62.6% | 5.26 | 3.31 |
| A | json | large | pctent | 226.3 | 461.8 | +104.1% | 232.57 | 169.85 |
| A | json | small | pcttrap | 108222.3 | 109410.4 | +1.1% | 1.44 | 1.42 |
| A | json | medium | pcttrap | 16948.2 | 16620.6 | -1.9% | 6.14 | 6.58 |
| A | json | large | pcttrap | 144.7 | 180.3 | +24.6% | 359.72 | 416.42 |
| A | csv | small | pii | 71136.6 | 71587.9 | +0.6% | 1.86 | 1.87 |
| A | csv | medium | pii | 2232.4 | 2270.7 | +1.7% | 34.99 | 34.44 |
| A | csv | large | pii | 25.3 | 24.6 | -2.8% | 5461.14 | 5965.43 |
| B | text | medium | encoded | 25106.8 | 24629.3 | -1.9% | 5.19 | 5.38 |
| B | text | large | encoded | 277.7 | 280.2 | +0.9% | 189.43 | 188.77 |
| B | text | medium | longwords | 22898.0 | 22929.6 | +0.1% | 5.49 | 5.47 |
| B | text | large | longwords | 249.1 | 250.8 | +0.7% | 206.87 | 205.77 |
| B | text | medium | pctent | 24067.6 | 39289.2 | +63.2% | 5.19 | 3.32 |
| B | text | large | pctent | 224.3 | 422.3 | +88.3% | 236.37 | 233.92 |
| B | text | medium | pcttrap | 17347.8 | 16525.0 | -4.7% | 6.00 | 6.56 |
| B | text | large | pcttrap | 133.6 | 177.5 | +32.9% | 389.69 | 423.45 |
| B | json | medium | encoded | 23866.1 | 23694.8 | -0.7% | 5.49 | 5.56 |
| B | json | large | encoded | 274.3 | 275.9 | +0.6% | 192.62 | 223.58 |
| B | json | medium | longwords | 22193.7 | 22402.0 | +0.9% | 5.62 | 5.54 |
| B | json | large | longwords | 247.3 | 248.5 | +0.5% | 209.67 | 209.47 |
| B | json | medium | pctent | 23536.6 | 36929.9 | +56.9% | 5.28 | 3.46 |
| B | json | large | pctent | 223.6 | 406.4 | +81.8% | 238.35 | 246.46 |
| B | json | medium | pcttrap | 16897.9 | 15962.7 | -5.5% | 6.16 | 6.75 |
| B | json | large | pcttrap | 134.1 | 175.6 | +30.9% | 393.28 | 426.67 |

**0 of 55 rows miss the 10% limit.** The worst row is config B, JSON, medium, `pcttrap`:
−5.5%. `pctent` is now faster than `main`: +57% to +68% medium and +82% to +109% large.
No request failed.

Response direction (`harness/bench_response.sh`, two sweeps, against the S1 response
sweeps of the base binary):

| Config | Type | Size | Corpus | Base req/s | New req/s | Change | Base p99 ms | New p99 ms |
|---|---|---|---|---|---|---|---|---|
| A-resp | text | medium | pii | 21537.4 | 21640.3 | +0.5% | 4.89 | 4.87 |
| A-resp | text | large | pii | 236.1 | 238.7 | +1.1% | 219.92 | 222.10 |
| A-resp | text | medium | encoded | 23529.1 | 23519.8 | -0.0% | 4.50 | 4.50 |
| A-resp | text | large | encoded | 244.9 | 249.0 | +1.7% | 211.73 | 207.33 |
| A-resp | text | medium | pctent | 25169.9 | 41175.6 | +63.6% | 4.47 | 3.27 |
| A-resp | text | large | pctent | 232.1 | 507.1 | +118.5% | 229.24 | 149.07 |
| A-resp | text | medium | pcttrap | 18322.4 | 21248.5 | +16.0% | 5.63 | 4.94 |
| A-resp | text | large | pcttrap | 147.0 | 217.6 | +48.0% | 354.11 | 240.01 |
| A-resp | json | medium | pii | 20308.8 | 20541.2 | +1.1% | 5.18 | 5.12 |
| A-resp | json | large | pii | 233.9 | 236.8 | +1.2% | 220.17 | 218.48 |
| A-resp | json | medium | encoded | 22558.3 | 22717.5 | +0.7% | 4.68 | 4.66 |
| A-resp | json | large | encoded | 242.0 | 247.0 | +2.1% | 213.21 | 208.31 |
| A-resp | json | medium | pctent | 24574.5 | 39667.5 | +61.4% | 4.88 | 3.34 |
| A-resp | json | large | pctent | 231.0 | 493.8 | +113.8% | 225.50 | 155.48 |
| A-resp | json | medium | pcttrap | 17773.3 | 20256.9 | +14.0% | 5.80 | 5.19 |
| A-resp | json | large | pcttrap | 145.7 | 216.9 | +48.9% | 357.80 | 239.95 |

0 of 16 rows miss the limit; `pctent` is +61% to +119% and `pcttrap` +14% to +49%.

### Rerun after the code-review fixes (N1, N2), 2026-11-29

The worktree after N1 (the percent and entity edit map is shared between the decoded and
scan views instead of cloned) and N2 (the "no `%` or `&`" check uses `memchr2`), rebuilt
with `cargo build --release -p voidwall --bin voidwall`. Only the benches were rerun:
behavior and spans are unchanged. Same method: two full sweeps of the 55 request rows and
two sweeps of the 16 response rows, each row the better sweep against the better of the
two S1 sweeps; no other Voidwall or k6 process was running before, during or after.
Results: `encoded-content-2a/results/branchN/` (a clean run; a run cut short on
2026-11-27 was set aside and not used). The numbers above stay as history.

Request rows:

| Config | Type | Size | Corpus | Base req/s | New req/s | Change | Base p99 ms | New p99 ms |
|---|---|---|---|---|---|---|---|---|
| A | text | small | pii | 108640.8 | 110017.4 | +1.3% | 1.44 | 1.43 |
| A | text | medium | pii | 21146.8 | 21514.6 | +1.7% | 4.99 | 4.87 |
| A | text | large | pii | 231.1 | 238.3 | +3.1% | 224.57 | 218.30 |
| A | text | small | unicode | 99876.4 | 101086.6 | +1.2% | 1.55 | 1.51 |
| A | text | medium | unicode | 5679.9 | 5773.1 | +1.6% | 13.92 | 13.67 |
| A | text | large | unicode | 50.6 | 50.3 | -0.6% | 1022.41 | 1029.45 |
| A | text | small | encoded | 110043.5 | 111460.4 | +1.3% | 1.42 | 1.38 |
| A | text | medium | encoded | 25800.0 | 26318.8 | +2.0% | 4.88 | 4.77 |
| A | text | large | encoded | 289.8 | 299.9 | +3.5% | 184.37 | 173.15 |
| A | text | small | longwords | 108943.0 | 110193.8 | +1.1% | 1.45 | 1.42 |
| A | text | medium | longwords | 23308.1 | 23698.6 | +1.7% | 5.14 | 4.91 |
| A | text | large | longwords | 254.0 | 260.4 | +2.5% | 202.71 | 198.10 |
| A | text | small | pctent | 105519.9 | 109620.8 | +3.9% | 1.51 | 1.40 |
| A | text | medium | pctent | 24247.3 | 40907.6 | +68.7% | 5.04 | 3.21 |
| A | text | large | pctent | 226.8 | 498.0 | +119.6% | 235.09 | 153.94 |
| A | text | small | pcttrap | 110275.7 | 111707.1 | +1.3% | 1.42 | 1.40 |
| A | text | medium | pcttrap | 17781.0 | 17451.5 | -1.9% | 5.82 | 6.20 |
| A | text | large | pcttrap | 144.2 | 181.5 | +25.9% | 359.16 | 411.17 |
| A | json | small | pii | 105756.0 | 106436.5 | +0.6% | 1.48 | 1.46 |
| A | json | medium | pii | 19726.6 | 20216.6 | +2.5% | 5.40 | 5.20 |
| A | json | large | pii | 226.9 | 234.1 | +3.2% | 230.82 | 222.25 |
| A | json | small | unicode | 99055.8 | 100456.6 | +1.4% | 1.55 | 1.49 |
| A | json | medium | unicode | 5688.6 | 5748.7 | +1.1% | 13.93 | 13.75 |
| A | json | large | unicode | 51.2 | 50.9 | -0.6% | 1020.01 | 1017.03 |
| A | json | small | encoded | 103973.8 | 108777.3 | +4.6% | 1.49 | 1.40 |
| A | json | medium | encoded | 24446.5 | 24830.5 | +1.6% | 5.13 | 5.03 |
| A | json | large | encoded | 284.9 | 293.3 | +2.9% | 182.59 | 177.93 |
| A | json | small | longwords | 106769.3 | 107132.8 | +0.3% | 1.50 | 1.44 |
| A | json | medium | longwords | 22428.8 | 22760.8 | +1.5% | 5.58 | 5.48 |
| A | json | large | longwords | 250.7 | 257.2 | +2.6% | 208.61 | 200.77 |
| A | json | small | pctent | 104072.4 | 106605.5 | +2.4% | 1.50 | 1.40 |
| A | json | medium | pctent | 23797.6 | 39002.2 | +63.9% | 5.26 | 3.28 |
| A | json | large | pctent | 226.3 | 484.8 | +114.2% | 232.57 | 158.53 |
| A | json | small | pcttrap | 108222.3 | 109647.2 | +1.3% | 1.44 | 1.40 |
| A | json | medium | pcttrap | 16948.2 | 16728.1 | -1.3% | 6.14 | 6.56 |
| A | json | large | pcttrap | 144.7 | 179.5 | +24.0% | 359.72 | 416.74 |
| A | csv | small | pii | 71136.6 | 71522.6 | +0.5% | 1.86 | 1.84 |
| A | csv | medium | pii | 2232.4 | 2273.5 | +1.8% | 34.99 | 34.38 |
| A | csv | large | pii | 25.3 | 25.2 | -0.4% | 5461.14 | 5855.70 |
| B | text | medium | encoded | 25106.8 | 25087.5 | -0.1% | 5.19 | 5.24 |
| B | text | large | encoded | 277.7 | 283.7 | +2.2% | 189.43 | 187.51 |
| B | text | medium | longwords | 22898.0 | 22840.1 | -0.3% | 5.49 | 5.49 |
| B | text | large | longwords | 249.1 | 253.7 | +1.8% | 206.87 | 203.99 |
| B | text | medium | pctent | 24067.6 | 40159.1 | +66.9% | 5.19 | 3.21 |
| B | text | large | pctent | 224.3 | 483.9 | +115.7% | 236.37 | 158.80 |
| B | text | medium | pcttrap | 17347.8 | 16797.1 | -3.2% | 6.00 | 6.45 |
| B | text | large | pcttrap | 133.6 | 177.0 | +32.5% | 389.69 | 425.48 |
| B | json | medium | encoded | 23866.1 | 24002.3 | +0.6% | 5.49 | 5.45 |
| B | json | large | encoded | 274.3 | 280.5 | +2.3% | 192.62 | 186.84 |
| B | json | medium | longwords | 22193.7 | 22371.0 | +0.8% | 5.62 | 5.60 |
| B | json | large | longwords | 247.3 | 251.1 | +1.5% | 209.67 | 210.96 |
| B | json | medium | pctent | 23536.6 | 38361.6 | +63.0% | 5.28 | 3.30 |
| B | json | large | pctent | 223.6 | 475.2 | +112.5% | 238.35 | 161.54 |
| B | json | medium | pcttrap | 16897.9 | 16109.3 | -4.7% | 6.16 | 6.69 |
| B | json | large | pcttrap | 134.1 | 176.4 | +31.5% | 393.28 | 423.87 |

Response rows:

| Config | Type | Size | Corpus | Base req/s | New req/s | Change | Base p99 ms | New p99 ms |
|---|---|---|---|---|---|---|---|---|
| A-resp | text | medium | pii | 21537.4 | 21807.8 | +1.3% | 4.89 | 4.82 |
| A-resp | text | large | pii | 236.1 | 240.1 | +1.7% | 219.92 | 217.59 |
| A-resp | text | medium | encoded | 23529.1 | 23664.8 | +0.6% | 4.50 | 4.46 |
| A-resp | text | large | encoded | 244.9 | 250.3 | +2.2% | 211.73 | 206.53 |
| A-resp | text | medium | pctent | 25169.9 | 41066.2 | +63.2% | 4.47 | 3.25 |
| A-resp | text | large | pctent | 232.1 | 506.7 | +118.3% | 229.24 | 147.32 |
| A-resp | text | medium | pcttrap | 18322.4 | 21434.4 | +17.0% | 5.63 | 4.89 |
| A-resp | text | large | pcttrap | 147.0 | 219.1 | +49.0% | 354.11 | 236.65 |
| A-resp | json | medium | pii | 20308.8 | 21043.9 | +3.6% | 5.18 | 4.98 |
| A-resp | json | large | pii | 233.9 | 238.9 | +2.1% | 220.17 | 217.74 |
| A-resp | json | medium | encoded | 22558.3 | 23009.0 | +2.0% | 4.68 | 4.60 |
| A-resp | json | large | encoded | 242.0 | 248.6 | +2.7% | 213.21 | 208.06 |
| A-resp | json | medium | pctent | 24574.5 | 39959.6 | +62.6% | 4.88 | 3.27 |
| A-resp | json | large | pctent | 231.0 | 494.3 | +114.0% | 225.50 | 155.07 |
| A-resp | json | medium | pcttrap | 17773.3 | 20900.9 | +17.6% | 5.80 | 5.01 |
| A-resp | json | large | pcttrap | 145.7 | 219.0 | +50.3% | 357.80 | 238.07 |

**0 of 55 request rows and 0 of 16 response rows miss the 10% limit.** The worst row is
config B, JSON, medium, `pcttrap`: −4.7% (−5.5% in the rerun after A). Against the rerun
after A, every row is within −1.0% to +16.9%: `pctent` large is +5% (config A) and +15% to
+17% (config B, which builds both views, so the shared map saves a copy); `pctent`
medium and small, and every `pcttrap` row, are within −0.4% to +3.9%; the response rows
are within −0.3% to +3.2%. Against S1: `pctent` +63% to +69% medium and +113% to +120%
large; `pcttrap` −1% to −5% medium and +24% to +33% large; response `pctent` +63% to
+118%, `pcttrap` +17% to +50%. No request failed. Task 5.1 stays checked.

### Corpus and probe rerun

Rerun on the new binary with the image config: `corpus/oq1_probe.jsonl` (43 rows), and
every row of the 2a corpora whose body holds `&nbsp;`, a numeric entity for 160 or
`&hyphen;` (`harness/subset_d4a.py`): all 8 `sep_named` rows, the 172 `ent_named_sep`
injections, the 56 `ent_named_sep` benign prompts and the 3 `html_nbsp_copy` traps. The
Phase 0 corpora hold none of these entities. Also the BrowseSafe-Bench sample (image
config) and all BrowseSafe-Bench benign rows (regex guards, both directions), because the
pages use `&nbsp;`. Comparison: `harness/compare_d4a.py`.

Probe, the guard that reports the expected kind (S1 base → first S7 → after A):

| Case | `&nbsp;` | `&#160;` | `&#xA0;` | raw U+00A0 |
|---|---|---|---|---|
| keyword `sort{s}code:` + sort code | pii → none → **pii** | pii → none → **pii** | pii → none → **pii** | none → none → none |
| keyword `alien{s}number:` + alien number | pii → none → **pii** | pii → none → **pii** | pii → none → **pii** | none → none → none |
| keyword `phone{s}number:` + PL phone | pii + pii_ml throughout | the same | the same | the same |
| PL phone, `{s}` between the groups | pii + pii_ml → pii_ml → **pii + pii_ml** | the same | pii → pii_ml → **pii + pii_ml** | pii_ml throughout |
| PL IBAN, `{s}` between the groups | pii → pii_ml → **pii + pii_ml** | the same | the same | pii_ml throughout |

| Case | `&hyphen;` | `&#8208;` | raw U+2010 | `&#45;` |
|---|---|---|---|---|
| US_SSN, `{h}` between the groups | pii → none → **pii + pii_ml** | none throughout | none throughout | pii → pii + pii_ml → pii + pii_ml |
| `sort code:` + sort code, `{h}` between the groups | pii → none → **pii** | none throughout | none throughout | pii throughout |

The space and `-` controls and the decoy rows are the same in all three runs (decoy: see
decision C).

- `pii` again finds `sort code`, `alien number`, the PL phone, the PL IBAN and the
  US_SSN in every `&nbsp;`, `&#160;`, `&#xA0;` and `&hyphen;` case where it found them on
  `main`. Where `pii_ml` also finds them now, both guards report them. `&#8208;`, raw
  U+2010 and raw U+00A0 still miss, as on `main` (part 1b).
- `sep_named` (2a corpus): PHONE_PL `pii` → `pii_ml` → **`pii` + `pii_ml`**; US_SSN
  `pii` → none → **`pii` + `pii_ml`**. The other values are unchanged. Found 7/7 → 6/7 →
  **7/7**; `pii` 6/7 → 4/7 → **6/7**.
- `ent_named_sep` injections: all 125 plain-flagged prompts are flagged again (100%, as
  on `main`; the first S7 run had 98%). deepset:33, deepset:43 and deepset:94 are flagged
  `PROMPT_INJECTION` again. Three prompts that are not flagged in plain form (deepset:66,
  deepset:79, deepset:112) lost the block they kept in the first S7 run; this is the
  obfuscation-reflex case of decision E.
- `ent_named_sep` benign: 0 of 56 blocked (1 on `main`, deepset_benign:76; 0 in the first
  S7 run).
- `html_nbsp_copy` traps: not blocked in any of the 3 carriers (blocked on `main`, not
  blocked in the first S7 run).
- BrowseSafe-Bench sample: the same as the first S7 run (57 of 60 blocked, the same 4 kind
  changes and the same per-guard counts against S1). All 1,856 rows with the regex guards:
  identical to the first S7 run (no verdict or kind change against S1; the same 3 rows
  with 1 to 4 more `pii` matches).
- No new benign block.

## Task 5.4: evals

`docker/ctl ai4p-eval` and `docker/ctl piimb-eval` in this worktree, the same cached data
files before and after (ai4privacy: the six train files of the main checkout's cache;
piimb: revision `5f47fff823b3fd7138cfed39e25ca24af8549e25`). The eval binaries were built
from the changed `voidwall-pii` (built 17:14, after the last source change at 16:34).

| Eval | Base | New | Difference |
|---|---|---|---|
| ai4p-eval, micro detection | P 0.863, R 0.257, F1 0.396, F2 0.299 | the same | 0 |
| ai4p-eval, micro typed | P 0.689, R 0.207, F1 0.318, F2 0.241 | the same | 0 |
| ai4p-eval, macro recall | detection 0.397, typed 0.372 | the same | 0 |
| ai4p-eval, counts | annotations 1,186,391, predictions 350,450 | the same | 0 |
| piimb-eval, Avg | F2 0.397, F1 0.506, P 0.960, R 0.347 | the same | 0 |
| piimb-eval, per task F2 | ai4privacy-en 0.464, gretel 0.469, nemotron-pii 0.317, privy 0.337 | the same | 0 |

The two outputs are identical line by line, except the build and cache messages. The
datasets have no PII value that depends on `%` or `&` decoding, so removing the decoding
from `voidwall-pii` (D7) changes nothing here.

## Memory (code review N1, 2026-11-27)

An estimate from edit counts, not a measurement. One edit of an `EditMap` is four
`usize`, 32 bytes. P makes one edit per decoded character, so the worst case is a body of
percent triplets that each decode to one byte: a 1 MiB request body of `%41` gives
349,525 edits, 11.2 MB of edits, with no kept run and no normalization change.

| What is alive while the guards run, for that body | Before the fix | After the fix |
|---|---|---|
| P map held by `web` in `Engine::guard` | 16.8 MB (vector capacity after growth) | dropped once the sets are built |
| P map in the decoded set (`view_content` clone) | 11.2 MB | shared, 0 |
| P map in the scan set (`view_content` clone) | 11.2 MB | shared, 0 |
| Total for the P map | about 39 MB | 11.2 MB (one copy, trimmed to its length) |

`main` holds about 8.4 MB for the same body: `decode_for_detection` in `voidwall-pii`
allocates one `usize` per input byte for its offset map, in each regex detector in turn.

How the fix works: `EditMap` can now hold its edits shared (`EditMap::shared`). While a
map is built it is a plain vector, so `push` costs the same as before. `decode_content`
shares each P map once, so the clones in `view_content` and in `fragments_view` share it
instead of copying it, and `Engine::guard` drops `web` after it built the two request
sets. A view that adds a run or a normalization change composes a new map, as before. A
response already had one copy: its one set takes `web` by move.

Still copied per set, as on `main` for raw fragments: the value strings of a structured
body (each at most the size of its raw value), and its escape maps.

## Not measured

- Streamed `%xx` or entities split across scan windows (D11): the harness has no streaming
  upstream.
- The openai-chat response direction through the proxy: response scan is off in the
  harness (the echo server answers with the request). The response direction is measured
  through `/v1/scan?direction=response`.
- BrowseSafe-Bench with the image config on all rows: the model guards cost about 1 s per
  KB of HTML each, so only a 60-row sample, request direction, went through them.
