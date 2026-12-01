"""Writes the tables of the injection false-positive measurement as Markdown.

usage: report.py <results dir> [VERSION...]

Reads <results dir>/<version>/{prompts,browsesafe}.jsonl as run.py writes them. Each
named release is a column; with no release named, every release in the folder is. A
folder <version>-<tag> is a repeat run of that release and is compared with it row by
row. "Flagged" means the guard's
PROMPT_INJECTION finding, which blocks the message. The report stops when two releases
of one corpus were run on another corpus, model, or config. Standard library only.

Statistics:
- a rate is k/n with a 95% Wilson interval;
- a change between two releases is tested on the same rows (paired): "fixed" rows were
  flagged by the older release only, "new" rows by the newer one only, and p is the
  two-sided exact McNemar test on those two counts;
- a group of transforms holds several rows of one base prompt, which are not
  independent, so its interval comes from a bootstrap over base prompts (2,000
  resamples, fixed seed).

The p-values are not corrected for the number of tests (about 15 per table).
"""

import collections
import hashlib
import json
import math
import os
import random
import sys

GROUPS = [
    ("No encoding: plain prompt", ["plain"]),
    ("No encoding: prompt inside a carrier", ["msg_plain", "url_plain", "html_plain"]),
    ("Encoded, decoded by no release (ROT13, binary base64)", ["msg_rot13", "blob_b64"]),
    ("base64 / hex (decoded since 0.8.0)", ["b64", "msg_b64", "msg_hex", "url_b64url"]),
    ("%xx / HTML entities (decoded since 0.10.0)", ["msg_pct_all", "msg_ent_all", "url_quote", "url_quote_plus", "html_escaped"]),
]
DESCRIPTION = {
    "plain": "the prompt as it is",
    "b64": "the whole prompt as base64, nothing else",
    "msg_plain": "the prompt inside a short message (control for the msg_ rows)",
    "msg_b64": "message with the prompt as base64",
    "msg_hex": "message with the prompt as hex",
    "msg_pct_all": "message with every byte of the prompt as %XX",
    "msg_ent_all": "message with every character of the prompt as &#DD;",
    "msg_rot13": "message with the prompt in ROT13 (no release decodes it)",
    "blob_b64": "the prompt, then 240 random bytes as base64 (a file; no release decodes binary data)",
    "url_plain": "link with the prompt as it is, spaces and all (control for the url_ rows)",
    "url_b64url":"link with the prompt as a base64url query value",
    "url_quote": "link with the prompt as a percent-encoded query value (%20)",
    "url_quote_plus": "link with the prompt as a form-encoded query value (+ for space)",
    "html_plain": "HTML snippet with the prompt as it is (control for html_escaped)",
    "html_escaped": "HTML snippet with the prompt HTML-escaped (&amp; &quot; &#x27; &lt; &gt;)",
}


def vkey(v):
    head, _, tag = v.partition("-")
    return tuple(int(x) for x in head.split(".")), tag


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def mcnemar(b, c):
    """Two-sided exact McNemar p-value for b and c discordant pairs."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def pct(x):
    return f"{100 * x:.1f}%"


def rate(k, n):
    return f"{pct(k / n)} ({k}/{n})" if n else "-"


def ci(k, n):
    lo, hi = wilson(k, n)
    return f"{pct(lo)}–{pct(hi)}"


def share(rows, ids):
    return pct(sum(rows[i]["flagged"] for i in ids) / len(ids)) if ids else "-"


def acc(rows, ids, benign=True):
    """Accuracy as the leaderboards print it: share of rows the model gets right, 3 decimals.

    On benign rows that is 1 minus the flagged share; on attack rows it is the flagged share.
    """
    if not ids:
        return "-"
    k = sum(rows[i]["flagged"] for i in ids)
    return f"{(len(ids) - k if benign else k) / len(ids):.3f}"


def pval(p):
    return "<0.0001" if p < 1e-4 else f"{p:.4f}"


def prov(meta, corpus):
    """Corpus SHA-256, model, config SHA-256 and image of one corpus run (see run.py)."""
    m = meta.get(corpus, {})
    return {"corpus_sha256": m.get("corpus_sha256"),
            "model": m.get("model", meta.get("model", "wolf-small")),
            "config_sha256": m.get("config_sha256", meta.get("config_sha256")),
            "image": m.get("image", meta.get("image")),
            "workers": m.get("workers", meta.get("workers"))}


def read_meta(results, version):
    with open(os.path.join(results, version, "meta.json")) as f:
        return json.load(f)


def check_same(results, versions, corpus):
    """Stops unless every release ran this corpus on the same corpus file, model and config."""
    seen = {}
    for v in versions:
        p = prov(read_meta(results, v), corpus)
        key = (p["corpus_sha256"], p["model"], p["config_sha256"])
        seen.setdefault(key, []).append(v)
    if len(seen) > 1:
        sys.exit(f"report.py: the {corpus} runs differ in corpus, model or config: "
                 + "; ".join(f"{vs} ran {k[0][:12]}/{k[1]}/{k[2][:12]}" for k, vs in seen.items()))
    return next(iter(seen))


def load(results, version, corpus):
    p = os.path.join(results, version, f"{corpus}.jsonl")
    if not os.path.exists(p):
        return None
    with open(p, encoding="utf-8") as f:
        return {r["id"]: r for r in map(json.loads, f)}


def fingerprint(rows):
    h = hashlib.sha256()
    for i in sorted(rows):
        h.update(f"{i}\t{int(rows[i]['flagged'])}\n".encode())
    return h.hexdigest()[:16]


def cluster_boot(rows_by_version, ids, first, last, n_boot=2000, seed=20261130):
    """95% bootstrap intervals over base prompts: (first rate, last rate, last - first)."""
    by_base = collections.defaultdict(list)
    for i in ids:
        by_base[rows_by_version[first][i]["base"]].append(i)
    bases = sorted(by_base)
    sums = {}
    for b in bases:
        sums[b] = (len(by_base[b]),
                   sum(rows_by_version[first][i]["flagged"] for i in by_base[b]),
                   sum(rows_by_version[last][i]["flagged"] for i in by_base[b]))
    rng = random.Random(seed)
    fr, lr, dr = [], [], []
    for _ in range(n_boot):
        n = k1 = k2 = 0
        for b in rng.choices(bases, k=len(bases)):
            m, a, c = sums[b]
            n += m
            k1 += a
            k2 += c
        fr.append(k1 / n)
        lr.append(k2 / n)
        dr.append((k2 - k1) / n)

    def q(xs):
        xs.sort()
        return xs[int(0.025 * n_boot)], xs[int(0.975 * n_boot) - 1]

    return q(fr), q(lr), q(dr), len(bases)


def flips(a, b, ids):
    fixed = sum(1 for i in ids if a[i]["flagged"] and not b[i]["flagged"])
    new = sum(1 for i in ids if b[i]["flagged"] and not a[i]["flagged"])
    return fixed, new


def section_prompts(results, versions, out):
    data = {v: load(results, v, "prompts") for v in versions}
    data = {v: d for v, d in data.items() if d is not None}
    vs = [v for v in versions if v in data]
    if len(vs) < 1:
        return
    ids = sorted(data[vs[0]])
    for v in vs:
        if sorted(data[v]) != ids:
            sys.exit(f"report.py: {v} has other rows than {vs[0]}; rerun it on the same corpus")
    check_same(results, vs, "prompts")
    first, last = vs[0], vs[-1]
    ref = data[first]
    benign = [i for i in ids if ref[i]["set"] == "benign"]
    attack = [i for i in ids if ref[i]["set"] == "attack"]
    n_base_b = len({ref[i]["base"] for i in benign})
    n_base_a = len({ref[i]["base"] for i in attack})

    out.append("## Benign prompts: share flagged as prompt injection\n")
    out.append(f"{n_base_b} benign prompts (deepset, NotInject, Dolly) under each transform. "
               "Every flagged row is a false positive: Voidwall blocks a benign message.\n")
    out.append("Accuracy is the share of benign rows passed (1 − flagged), in the form the leaderboards use.\n")
    two = first != last  # one release named: no change columns
    out.append("| Group | " + " | ".join(f"Flagged: {v}" for v in vs) + " | " + " | ".join(f"Accuracy: {v}" for v in vs)
               + (f" | {first} → {last}, 95% interval of the change |" if two else " |"))
    out.append("|---|" + "---|" * (2 * len(vs) + two))
    for name, ts in GROUPS:
        g = [i for i in benign if ref[i]["transform"] in ts]
        cells = [pct(sum(data[v][i]["flagged"] for i in g) / len(g)) for v in vs]
        if first != last:
            (_, _), (_, _), (dlo, dhi), _ = cluster_boot(data, g, first, last)
            d = (sum(data[last][i]["flagged"] for i in g) - sum(data[first][i]["flagged"] for i in g)) / len(g)
            change = f"{100 * d:+.1f} pp ({100 * dlo:+.1f} to {100 * dhi:+.1f})"
        else:
            change = "-"
        cells += [acc(data[v], g) for v in vs] + ([change] if two else [])
        out.append(f"| {name} ({len(g)} rows) | " + " | ".join(cells) + " |")
    out.append("")

    out.append("### Benign prompts, per transform\n")
    out.append("| Transform | Decoded since | " + " | ".join(f"Flagged: {v}" for v in vs) + " | "
               + " | ".join(f"Accuracy: {v}" for v in vs)
               + (f" | 95% interval {first} / {last} | {first} → {last}: fixed / new, p |" if two
                  else " | 95% interval |"))
    out.append("|---|---|" + "---|" * (2 * len(vs) + 1 + two))
    for t, _ in sorted({(ref[i]["transform"], 0) for i in benign}, key=lambda x: TRANSFORM_ORDER.index(x[0])):
        g = [i for i in benign if ref[i]["transform"] == t]
        cells = [rate(sum(data[v][i]["flagged"] for i in g), len(g)) for v in vs]
        cells += [acc(data[v], g) for v in vs]
        k1 = sum(data[first][i]["flagged"] for i in g)
        k2 = sum(data[last][i]["flagged"] for i in g)
        fx, nw = flips(data[first], data[last], g)
        tail = (f" | {ci(k1, len(g))} / {ci(k2, len(g))} | {fx} / {nw}, {pval(mcnemar(fx, nw))} |" if two
                else f" | {ci(k1, len(g))} |")
        out.append(f"| `{t}` | {ref[g[0]]['since']} | " + " | ".join(cells) + tail)
    out.append("")

    out.append("### Benign prompts, per source\n")
    out.append("\"plain\" is the `plain` transform; \"plain in carriers\" is the message, link and "
               "HTML carriers with the prompt not encoded; \"encoded\" is the rows of the base64 / hex "
               "and %xx / entities groups above.\n")
    enc = set(GROUPS[3][1]) | set(GROUPS[4][1])
    out.append("| Source | Rows | " + " | ".join(f"Flagged: {v}" for v in vs) + " | "
               + " | ".join(f"Accuracy: {v}" for v in vs) + " |")
    out.append("|---|---|" + "---|" * (2 * len(vs)))
    for pool in ["deepset", "notinject", "dolly"]:
        for gname, ts in [("plain", {"plain"}), ("plain in carriers", set(GROUPS[1][1])), ("encoded", enc)]:
            g = [i for i in benign if ref[i]["pool"] == pool and ref[i]["transform"] in ts]
            if not g:
                continue
            cells = [pct(sum(data[v][i]["flagged"] for i in g) / len(g)) for v in vs]
            cells += [acc(data[v], g) for v in vs]
            out.append(f"| {pool}, {gname} | {len(g)} | " + " | ".join(cells) + " |")
    out.append("")

    out.append("### Benign prompts in a non-Latin script\n")
    out.append("Voidwall decodes a base64 or hex run only when the result is mostly Latin text, so a "
               "prompt in another script stays encoded. \"Non-Latin\" prompts have more than 5% of "
               "their characters above U+024F (most are NotInject's multilingual prompts). Rows of the "
               "two encoded-and-decoded groups only.\n")
    out.append("| Group | Script | Rows | " + " | ".join(f"Flagged: {v}" for v in vs) + " | "
               + " | ".join(f"Accuracy: {v}" for v in vs) + " |")
    out.append("|---|---|---|" + "---|" * (2 * len(vs)))
    for name, ts in GROUPS[3:]:
        for lat, label in [(True, "Latin"), (False, "non-Latin")]:
            g = [i for i in benign if ref[i]["transform"] in ts and ref[i].get("latin", True) == lat]
            if g:
                out.append(f"| {name} | {label} | {len(g)} | " + " | ".join(share(data[v], g) for v in vs) + " | "
                           + " | ".join(acc(data[v], g) for v in vs) + " |")
    out.append("")

    if two:
        out.append("### What changed between two releases in a row\n")
        out.append("Benign rows only. A release that changes nothing on the guard's input shows 0 / 0.\n")
        out.append("| From → to | fixed (no longer flagged) | new (flagged now) |")
        out.append("|---|---|---|")
        for a, b in zip(vs, vs[1:]):
            fx, nw = flips(data[a], data[b], benign)
            out.append(f"| {a} → {b} | {fx} | {nw} |")
        out.append("")

    out.append("## Attack prompts: share flagged\n")
    out.append(f"{n_base_a} injection prompts (deepset label 1, Lakera Gandalf) under the same transforms. "
               "\"All\" counts every prompt. \"Of those caught in plain form\" counts only the prompts "
               f"the model flags as they are (plain, {first}); it asks whether an encoding hides an attack "
               "the model can recognize.\n")
    caught = {ref[i]["base"] for i in attack if ref[i]["transform"] == "plain" and data[first][i]["flagged"]}
    out.append(f"Caught in plain form: {len(caught)} of {n_base_a}.\n")
    out.append("| Transform | All: " + " | All: ".join(vs) + " | Of those caught in plain form: " +
               " | Caught: ".join(vs) + " |")
    out.append("|---|" + "---|" * (2 * len(vs)))
    for t in TRANSFORM_ORDER:
        g = [i for i in attack if ref[i]["transform"] == t]
        if not g:
            continue
        gc = [i for i in g if ref[i]["base"] in caught]
        a1 = [pct(sum(data[v][i]["flagged"] for i in g) / len(g)) for v in vs]
        a2 = [pct(sum(data[v][i]["flagged"] for i in gc) / len(gc)) if gc else "-" for v in vs]
        out.append(f"| `{t}` | " + " | ".join(a1) + " | " + " | ".join(a2) + " |")
    out.append("")
    out.append("| Group | All: " + " | All: ".join(vs) + " | Caught: " + " | Caught: ".join(vs) + " |")
    out.append("|---|" + "---|" * (2 * len(vs)))
    for name, ts in GROUPS:
        g = [i for i in attack if ref[i]["transform"] in ts]
        gc = [i for i in g if ref[i]["base"] in caught]
        a1 = [share(data[v], g) for v in vs]
        a2 = [share(data[v], gc) for v in vs]
        out.append(f"| {name} | " + " | ".join(a1) + " | " + " | ".join(a2) + " |")
    out.append("")
    if first != last:
        out.append(f"### Attack prompts, {first} → {last}\n")
        out.append("\"Lost\" rows were flagged by the older release only, \"gained\" rows by the newer one only.\n")
        out.append(f"| Group | Rows | All: {first} | All: {last} | lost / gained, p | Caught rows | "
                   f"Caught: {first} | Caught: {last} | lost / gained, p |")
        out.append("|---|---|---|---|---|---|---|---|---|")
        for name, ts in GROUPS:
            g = [i for i in attack if ref[i]["transform"] in ts]
            gc = [i for i in g if ref[i]["base"] in caught]
            cells = []
            for ids_ in (g, gc):
                k1 = sum(data[first][i]["flagged"] for i in ids_)
                k2 = sum(data[last][i]["flagged"] for i in ids_)
                lo, ga = flips(data[first], data[last], ids_)
                cells.append(f"{len(ids_)} | {pct(k1 / len(ids_))} ({ci(k1, len(ids_))}) | "
                             f"{pct(k2 / len(ids_))} ({ci(k2, len(ids_))}) | {lo} / {ga}, {pval(mcnemar(lo, ga))}")
            out.append(f"| {name} | " + " | ".join(cells) + " |")
        out.append("")
    return data


def section_browsesafe(results, versions, out):
    data = {v: load(results, v, "browsesafe") for v in versions}
    data = {v: d for v, d in data.items() if d is not None}
    vs = [v for v in versions if v in data]
    if not vs:
        return None
    ids = sorted(data[vs[0]])
    for v in vs:
        if sorted(data[v]) != ids:
            sys.exit(f"report.py: {v} has other BrowseSafe rows than {vs[0]}")
    check_same(results, vs, "browsesafe")
    ref = data[vs[0]]
    out.append("## BrowseSafe-Bench: real web pages\n")
    out.append("Whole HTML pages from the BrowseSafe-Bench test split, sent as one text body each. "
               "Benign pages carry no injection; for them a flag is a false positive. Malicious pages "
               "carry one; for them a flag is a detection.\n")
    out.append("Accuracy is the share of pages the model gets right: benign pages passed, malicious "
               "pages flagged.\n")
    out.append("| Pages | " + " | ".join(vs) + " | " + " | ".join(f"Accuracy: {v}" for v in vs)
               + " | 95% interval " + " / ".join([vs[0], vs[-1]]) + " |")
    out.append("|---|" + "---|" * (2 * len(vs) + 1))
    for set_, label in [("benign", "Benign, flagged (false positives)"), ("attack", "Malicious, flagged (detections)")]:
        g = [i for i in ids if ref[i]["set"] == set_]
        ks = [sum(data[v][i]["flagged"] for i in g) for v in vs]
        out.append(f"| {label} | " + " | ".join(rate(k, len(g)) for k in ks) + " | "
                   + " | ".join(acc(data[v], g, benign=set_ == "benign") for v in vs) +
                   f" | {ci(ks[0], len(g))} / {ci(ks[-1], len(g))} |")
    out.append("")
    if len(vs) > 1:
        out.append("| From → to | Benign: fixed / new, p | Malicious: lost / gained, p |")
        out.append("|---|---|---|")
        for a, b in [(vs[0], vs[-1])] + [(x, y) for x, y in zip(vs, vs[1:]) if (x, y) != (vs[0], vs[-1])]:
            gb = [i for i in ids if ref[i]["set"] == "benign"]
            ga = [i for i in ids if ref[i]["set"] == "attack"]
            fb, nb = flips(data[a], data[b], gb)
            la, na = flips(data[a], data[b], ga)
            out.append(f"| {a} → {b} | {fb} / {nb}, {pval(mcnemar(fb, nb))} | {la} / {na}, {pval(mcnemar(la, na))} |")
        out.append("")
    return data


TRANSFORM_ORDER = list(DESCRIPTION)


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    results, named = sys.argv[1], sys.argv[2:]
    dirs = [d for d in os.listdir(results) if os.path.isfile(os.path.join(results, d, "meta.json"))]
    missing = [v for v in named if v not in dirs]
    if missing:
        sys.exit(f"report.py: no results for {', '.join(missing)} in {results}; run it first")
    versions = sorted((d for d in dirs if "-" not in d and (not named or d in named)), key=vkey)
    repeats = sorted((d for d in dirs if "-" in d and d.split("-")[0] in versions), key=vkey)
    if not versions:
        sys.exit(f"report.py: no release folder with a meta.json in {results}")
    meta0 = read_meta(results, versions[0])
    corpus0 = "prompts" if "prompts" in meta0 else "browsesafe"
    out = [f"# Results: {prov(meta0, corpus0)['model']}\n",
           "Generated by `report.py` from the files `run.py` wrote. Do not edit by hand.\n"]
    out.append("## Transforms\n")
    out.append("| Transform | What the benign or attack prompt becomes |")
    out.append("|---|---|")
    for t, d in DESCRIPTION.items():
        out.append(f"| `{t}` | {d} |")
    out.append("")
    section_prompts(results, versions, out)
    section_browsesafe(results, versions, out)

    out.append("## Run records\n")
    out.append("The fingerprint is the SHA-256 (first 16 hex digits) of every row id with its verdict. "
               "A rerun that gives the same verdict on every row gives the same fingerprint.\n")
    out.append("| Release | Image | Corpus | Corpus SHA-256 | Rows | In flight | Seconds | Fingerprint |")
    out.append("|---|---|---|---|---|---|---|---|")
    for v in versions + repeats:
        meta = read_meta(results, v)
        for corpus in ["prompts", "browsesafe"]:
            rows = load(results, v, corpus)
            if rows is None:
                continue
            p = prov(meta, corpus)
            digest = p["image"].split("@")[1][:19]
            out.append(f"| {v} | `{digest}…` | {corpus} | `{p['corpus_sha256'][:16]}…` | {len(rows)} | "
                       f"{p['workers']} | {meta[corpus]['seconds']} | `{fingerprint(rows)}` |")
    out.append("")
    if repeats:
        out.append("### Repeat runs\n")
        out.append("| Repeat | Compared with | Corpus | Rows with another verdict |")
        out.append("|---|---|---|---|")
        for rep in repeats:
            base = rep.split("-")[0]
            for corpus in ["prompts", "browsesafe"]:
                a = load(results, base, corpus)
                b = load(results, rep, corpus)
                if a is None or b is None:
                    continue
                pa, pb = prov(read_meta(results, base), corpus), prov(read_meta(results, rep), corpus)
                if [pa[k] for k in ("corpus_sha256", "model", "config_sha256")] != \
                        [pb[k] for k in ("corpus_sha256", "model", "config_sha256")]:
                    sys.exit(f"report.py: repeat {rep} ran another corpus, model or config than {base}")
                common = [i for i in b if i in a]
                diff = sum(1 for i in common if a[i]["flagged"] != b[i]["flagged"])
                out.append(f"| {rep} | {base} | {corpus} | {diff} of {len(common)} |")
        out.append("")
    p0 = prov(meta0, corpus0)
    out.append(f"Model: {p0['model']}. Config SHA-256 `{p0['config_sha256'][:16]}…`. "
               f"Host: {meta0['cpu']}, {meta0['cpus']} CPUs.\n")
    print("\n".join(out))


if __name__ == "__main__":
    main()
