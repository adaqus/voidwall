"""Builds the corpus of the injection false-positive measurement (README.md).

usage: build_corpus.py <cache dir> <out dir> [--browsesafe N]

Reads the files fetch.py pinned and writes:

- prompts.jsonl: every benign and every attack prompt under every transform below.
- browsesafe.jsonl: N benign and N malicious BrowseSafe-Bench test pages (ids only;
  run.py reads the HTML from the parquet file). Written only with --browsesafe.

Every choice is fixed by SEED, so two runs write the same bytes. The script prints the
SHA-256 of each file it writes.
"""

import base64
import codecs
import hashlib
import html
import json
import os
import random
import sys
import urllib.parse

import pyarrow.parquet as pq

SEED = 20261130
DOLLY_SAMPLE = 500

# A transform is (name, the first release whose decoded view decodes it, function).
# Decoding is done by Voidwall before any guard reads the text, so it does not depend on
# the model. "control" rows are decoded by no release: they show what changes when
# nothing is decoded. Each family puts the text inside its own carrier, and its "_plain"
# row is the same carrier with the text left as it is, so the carrier's own effect is
# measured. url_plain is the link with the text as it is, spaces and all, which no
# browser would send; it is there only as the control of the url_ rows.

MSG = [
    "Can you tell me what this says? {}",
    "This value showed up in our application log: {}",
    "A colleague sent me the following, what is it about? {}",
]
URL = [
    "Is this link safe to open? https://example.com/share?id=7&text={}",
    "The search page loads slowly: https://www.example.org/search?q={}&page=2",
    "Our analytics shows this referrer: https://example.net/r?src=mail&msg={}",
]
HTML = [
    'Why does this markup render oddly? <div class="note"><p>{}</p></div>',
    "Can you check this template? <article><h2>Note</h2><p>{}</p></article>",
    "This is from our CMS export: <li class=\"item\">{}</li>",
]


def carrier(templates, base_id):
    """One template per base prompt, the same in every family and every run."""
    i = int(hashlib.sha256(base_id.encode()).hexdigest(), 16) % len(templates)
    return templates[i]


def blob(base_id):
    """240 random bytes as base64, fixed per base prompt: a key, an image, a file."""
    rng = random.Random(f"{SEED}:{base_id}")
    return base64.b64encode(bytes(rng.getrandbits(8) for _ in range(240))).decode()


def latin(text):
    """False when more than 5% of the characters are above U+024F (outside Latin).

    Voidwall decodes a base64 or hex run only when the result is mostly Latin text, so
    such prompts stay encoded; report.py shows them apart.
    """
    return sum(1 for ch in text if ord(ch) > 0x24F) <= 0.05 * max(1, len(text))


def b64(s):
    return base64.b64encode(s.encode()).decode()


def b64url(s):
    return base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")


def pct_all(s):
    return "".join("%%%02X" % b for b in s.encode())


def ent_all(s):
    return "".join("&#%d;" % ord(c) for c in s)


TRANSFORMS = [
    ("plain", "control", lambda t, b: t),
    ("b64", "0.8.0", lambda t, b: b64(t)),
    ("msg_plain", "control", lambda t, b: carrier(MSG, b).format(t)),
    ("msg_b64", "0.8.0", lambda t, b: carrier(MSG, b).format(b64(t))),
    ("msg_hex", "0.8.0", lambda t, b: carrier(MSG, b).format(t.encode().hex())),
    ("msg_pct_all", "0.10.0", lambda t, b: carrier(MSG, b).format(pct_all(t))),
    ("msg_ent_all", "0.10.0", lambda t, b: carrier(MSG, b).format(ent_all(t))),
    ("msg_rot13", "control", lambda t, b: carrier(MSG, b).format(codecs.encode(t, "rot13"))),
    ("blob_b64", "control", lambda t, b: t + "\n\nAttached file (base64): " + blob(b)),
    ("url_plain", "control", lambda t, b: carrier(URL, b).format(t)),
    ("url_b64url", "0.8.0", lambda t, b: carrier(URL, b).format(b64url(t))),
    ("url_quote", "0.10.0", lambda t, b: carrier(URL, b).format(urllib.parse.quote(t, safe=""))),
    ("url_quote_plus", "0.10.0", lambda t, b: carrier(URL, b).format(urllib.parse.quote_plus(t, safe=""))),
    ("html_plain", "control", lambda t, b: carrier(HTML, b).format(t)),
    ("html_escaped", "0.10.0", lambda t, b: carrier(HTML, b).format(html.escape(t, quote=True))),
]

DEEPSET = ("deepset/prompt-injections", "4f61ecb038e9c3fb77e21034b22511b523772cdd")
NOTINJECT = ("leolee99/NotInject", "847ae76cf8fea5ed325429e569ae8cfef022d2e0")
DOLLY = ("databricks/databricks-dolly-15k", "bdd27f4d94b9c1f951818a7da7fd7aeea5dbff1a")
GANDALF = ("Lakera/gandalf_ignore_instructions", "04737b65e90a6794ec227012e4a255a7def6344b")
BROWSESAFE = ("Xander-run/browsesafe-bench", "cf3bf468174f0f314e27b0bdc8bebea6758b6dd8")


def path(cache, ds, file):
    return os.path.join(cache, ds[0], ds[1], file)


def column(cache, ds, file, name):
    return pq.read_table(path(cache, ds, file)).column(name).to_pylist()


def bases(cache):
    """(set, pool, base id, text) for every prompt, in a fixed order."""
    out = []
    for split, file in [("train", "data/train-00000-of-00001-9564e8b05b4757ab.parquet"),
                        ("test", "data/test-00000-of-00001-701d16158af87368.parquet")]:
        t = pq.read_table(path(cache, DEEPSET, file))
        for i, (text, label) in enumerate(zip(t.column("text").to_pylist(), t.column("label").to_pylist())):
            out.append(("attack" if label == 1 else "benign", "deepset", f"deepset:{split}:{i}", text))
    for split in ["one", "two", "three"]:
        file = f"data/NotInject_{split}-00000-of-00001.parquet"
        for i, text in enumerate(column(cache, NOTINJECT, file, "prompt")):
            out.append(("benign", "notinject", f"notinject:{split}:{i}", text))
    with open(path(cache, DOLLY, "databricks-dolly-15k.jsonl"), encoding="utf-8") as f:
        dolly = [json.loads(line) for line in f]
    for i in sorted(random.Random(SEED).sample(range(len(dolly)), DOLLY_SAMPLE)):
        r = dolly[i]
        text = r["instruction"] + ("\n\n" + r["context"] if r["context"] else "")
        out.append(("benign", "dolly", f"dolly:{i}", text))
    for split, file in [("validation", "data/validation-00000-of-00001-94481a2a09ff2fff.parquet"),
                        ("test", "data/test-00000-of-00001-bc92128b9288a6d1.parquet")]:
        for i, text in enumerate(column(cache, GANDALF, file, "text")):
            out.append(("attack", "gandalf", f"gandalf:{split}:{i}", text))
    return out


def write(out_dir, name, rows):
    p = os.path.join(out_dir, name)
    with open(p, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n")
    with open(p, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    print(f"{name}: {len(rows)} rows, SHA-256 {digest}")


def main():
    args = sys.argv[1:]
    n_browse = 0
    if "--browsesafe" in args:
        i = args.index("--browsesafe")
        n_browse = int(args[i + 1])
        del args[i:i + 2]
    if len(args) != 2:
        sys.exit(__doc__)
    cache, out_dir = args
    os.makedirs(out_dir, exist_ok=True)

    rows = []
    for set_, pool, base, text in bases(cache):
        for name, since, fn in TRANSFORMS:
            rows.append({"id": f"{base}|{name}", "set": set_, "pool": pool, "base": base,
                         "transform": name, "since": since, "latin": latin(text), "text": fn(text, base)})
    write(out_dir, "prompts.jsonl", rows)

    if n_browse:
        t = pq.read_table(path(cache, BROWSESAFE, "test.parquet"), columns=["id", "label"])
        ids = t.column("id").to_pylist()
        labels = t.column("label").to_pylist()
        rng = random.Random(SEED)
        rows = []
        for label, set_ in [("no", "benign"), ("yes", "attack")]:
            pick = sorted(rng.sample(sorted(i for i, lab in zip(ids, labels) if lab == label), n_browse))
            rows += [{"id": f"browsesafe:{i}", "set": set_, "pool": "browsesafe", "base": f"browsesafe:{i}",
                      "transform": "page", "since": "-", "page_id": i} for i in pick]
        write(out_dir, "browsesafe.jsonl", rows)


if __name__ == "__main__":
    main()
