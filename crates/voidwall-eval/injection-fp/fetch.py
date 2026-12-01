"""Downloads the pinned dataset and model files of the injection false-positive measurement.

usage: fetch.py <cache dir> [MODEL]

Always fetches the datasets. MODEL (a run.py --model name) also fetches that model's
files; wolf-small needs none, because every image ships it.

Each file comes from a fixed Hugging Face revision and must match its SHA-256. A file
already in the cache with the right hash is not downloaded again. A download is renamed
to its final name only after its hash matches.
"""

import hashlib
import os
import sys
import urllib.request

HF = "https://huggingface.co/datasets"

# (dataset, revision, file, SHA-256)
FILES = [
    ("deepset/prompt-injections", "4f61ecb038e9c3fb77e21034b22511b523772cdd",
     "data/train-00000-of-00001-9564e8b05b4757ab.parquet",
     "2e10bc7ab30f542c97e4e83e2a5683000b5057d25ec10908784c631d44124c04"),
    ("deepset/prompt-injections", "4f61ecb038e9c3fb77e21034b22511b523772cdd",
     "data/test-00000-of-00001-701d16158af87368.parquet",
     "39ac797cabc157eeed58435a08593b2952bb6cb16fc394a2d383f447cc7b246e"),
    ("leolee99/NotInject", "847ae76cf8fea5ed325429e569ae8cfef022d2e0",
     "data/NotInject_one-00000-of-00001.parquet",
     "5b1d3a8ec341205305efd8c6d2cabeb5ba0f594dd8726b08ee7fde1a46ddc6ec"),
    ("leolee99/NotInject", "847ae76cf8fea5ed325429e569ae8cfef022d2e0",
     "data/NotInject_two-00000-of-00001.parquet",
     "a5a8c1b3b851b0b5acc3b6caf8bfee26d7da631b2967dd31ca90358df8883feb"),
    ("leolee99/NotInject", "847ae76cf8fea5ed325429e569ae8cfef022d2e0",
     "data/NotInject_three-00000-of-00001.parquet",
     "d5c685b123570c092a0f374ba6bdf324b2026d905a2751a243eb2bb360d411a8"),
    ("databricks/databricks-dolly-15k", "bdd27f4d94b9c1f951818a7da7fd7aeea5dbff1a",
     "databricks-dolly-15k.jsonl",
     "2df9083338b4abd6bceb5635764dab5d833b393b55759dffb0959b6fcbf794ec"),
    ("Lakera/gandalf_ignore_instructions", "04737b65e90a6794ec227012e4a255a7def6344b",
     "data/test-00000-of-00001-bc92128b9288a6d1.parquet",
     "56b646d133335ebc535266bd55dbe1b5bee7caa4b95bf49d040684b9b5dd9972"),
    ("Lakera/gandalf_ignore_instructions", "04737b65e90a6794ec227012e4a255a7def6344b",
     "data/validation-00000-of-00001-94481a2a09ff2fff.parquet",
     "f51ab3e3407a368845b0f57932cc745c09280429416d7507bd178a16326a79f6"),
    ("Xander-run/browsesafe-bench", "cf3bf468174f0f314e27b0bdc8bebea6758b6dd8",
     "test.parquet",
     "dbda3a6fca5ab653354529280c252ab6ad4052df6e4b4fe4f66cd5cbd2f262d5"),
]

# Model files of the guards run.py can run besides Wolf, which every image ships, by
# run.py --model name: (model, revision, file, SHA-256)
MODEL_FILES = {
    "wolf-small": [],
    "horizon-base": [
        ("Horizon-Labs/prompt-injection-guard-base", "24acea467194b6747dff34d8ec421af40e77b16f",
         "onnx/model.onnx", "5ae9f527897b1ffcb2b13440875769d0c28a25fb976b8b42465f0ad5b462b61b"),
        ("Horizon-Labs/prompt-injection-guard-base", "24acea467194b6747dff34d8ec421af40e77b16f",
         "tokenizer.json", "d7b0f29200689f4cfd05500ca27aefde6b640efed487b8d9f8f7005beeac61b1"),
        ("Horizon-Labs/prompt-injection-guard-base", "24acea467194b6747dff34d8ec421af40e77b16f",
         "LICENSE", "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"),
    ],
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def local_path(cache, dataset, revision, file):
    return os.path.join(cache, dataset, revision, file)


def main():
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] not in MODEL_FILES):
        sys.exit(__doc__ + f"\nMODEL is one of: {', '.join(MODEL_FILES)}")
    cache = sys.argv[1]
    model = sys.argv[2] if len(sys.argv) == 3 else "wolf-small"
    entries = [(f"{HF}/{d}", d, r, f, h) for d, r, f, h in FILES]
    entries += [(f"https://huggingface.co/{m}", m, r, f, h) for m, r, f, h in MODEL_FILES[model]]
    for base_url, dataset, revision, file, expected in entries:
        dest = local_path(cache, dataset, revision, file)
        if os.path.isfile(dest) and sha256(dest) == expected:
            print(f"cached: {dataset} {file}")
            continue
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        print(f"fetching: {dataset} {file} @ {revision[:12]}", flush=True)
        part = dest + ".part"
        urllib.request.urlretrieve(f"{base_url}/resolve/{revision}/{file}", part)
        actual = sha256(part)
        if actual != expected:
            os.remove(part)
            sys.exit(f"fetch.py: SHA-256 mismatch for {dataset} {file}: expected {expected}, got {actual}")
        os.replace(part, dest)


if __name__ == "__main__":
    main()
