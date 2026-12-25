"""Scans the corpus with one Voidwall release image and writes one verdict per row.

usage: run.py <version> <corpus dir> <results dir> [--cache DIR] [--workers N]
              [--port N] [--only prompts|browsesafe] [--tag NAME]
              [--model wolf-small|horizon-base] [--rerun]

Starts the release image, pinned by digest, with the config of --model (default
wolf-small: wolf-only.toml); waits for /readyz; checks the SHA-256 of the model files
inside the container; sends every row to
POST /v1/scan?direction=request as text/plain; stops the container.

Writes <results dir>/<version>[-<tag>]/<corpus>.jsonl (row id and verdict, never the
text) and meta.json. A results file is kept, and not run again, only when meta.json
records the same corpus SHA-256, model, config SHA-256 and image for it; --rerun
measures it again anyway and replaces it.
"""

import argparse
import concurrent.futures as cf
import datetime
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))

# The wolf-small model.onnx of the Hugging Face revision, which these releases ship. A
# release that ships the converted graph (crates/voidwall-ml/export/) takes its hash
# from docker/fetch-models.sh.
WOLF_HF_ONNX = "49455de2407c134dd136c64ca38d67ca17f8426e99fe5c6e286d69af9932993f"

# The published images, pinned by digest (docker image inspect --format '{{.RepoDigests}}'),
# each with the SHA-256 of the wolf-small model.onnx it ships.
RELEASES = {
    "0.6.1": ("ghcr.io/adaqus/voidwall@sha256:4ad5125fc81c51bd1e51ffbba8b572abc4e731947f296258c74dfcaffcd8adbd",
              WOLF_HF_ONNX),
    "0.7.0": ("ghcr.io/adaqus/voidwall@sha256:b193edea8f677baf1568a3ce6982953c0c565622506bfb392e0cfd2eeb575cf4",
              WOLF_HF_ONNX),
    "0.8.0": ("ghcr.io/adaqus/voidwall@sha256:c07f31b7da4197ff4be19730433609f604ccebac5b76cfce1509652eb6f126dd",
              WOLF_HF_ONNX),
    "0.9.0": ("ghcr.io/adaqus/voidwall@sha256:85bac44675606eba517c782773891b27c1a12aca29824ae54a031dded91d98a9",
              WOLF_HF_ONNX),
    "0.10.0": ("ghcr.io/adaqus/voidwall@sha256:893a7cd97b53d82203e8ef814ab248e238e8303413c60104674f36c6d6ef7504",
              WOLF_HF_ONNX),
}

# The guard models. "files" are checked by SHA-256 inside the container; model_files()
# adds the file whose hash depends on the release. "mount" is a
# folder under the fetch.py cache that is mounted on "target"; Wolf needs none, because
# every measured image ships it (docker/fetch-models.sh).
MODELS = {
    "wolf-small": {
        "config": "wolf-only.toml",
        "mount": None,
        "files": {
            "/opt/voidwall/models/wolf-small/tokenizer.json":
                "7e426c3929b44e6ab4c931770b5f22b913280633f5a1c67c81e9ad64decef55c",
        },
    },
    "horizon-base": {
        "config": "horizon-base.toml",
        "mount": ("Horizon-Labs/prompt-injection-guard-base/24acea467194b6747dff34d8ec421af40e77b16f",
                  "/models/horizon-base"),
        "files": {
            "/models/horizon-base/onnx/model.onnx":
                "5ae9f527897b1ffcb2b13440875769d0c28a25fb976b8b42465f0ad5b462b61b",
            "/models/horizon-base/tokenizer.json":
                "d7b0f29200689f4cfd05500ca27aefde6b640efed487b8d9f8f7005beeac61b1",
        },
    },
}

BROWSESAFE = ("Xander-run/browsesafe-bench", "cf3bf468174f0f314e27b0bdc8bebea6758b6dd8", "test.parquet")


def sh(*cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout.strip()


def model_files(version, model):
    """The files of one model in one release, with the SHA-256 each must have."""
    files = dict(MODELS[model]["files"])
    if model == "wolf-small":
        files["/opt/voidwall/models/wolf-small/model.onnx"] = RELEASES[version][1]
    return files


def start(version, model, cache, port, name):
    m = MODELS[model]
    config = os.path.join(HERE, m["config"])
    mounts = ["-v", f"{config}:/etc/voidwall/voidwall.toml:ro"]
    if m["mount"]:
        if not cache:
            sys.exit(f"run.py: the {model} model needs --cache")
        mounts += ["-v", f"{os.path.abspath(os.path.join(cache, m['mount'][0]))}:{m['mount'][1]}:ro"]
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    sh("docker", "run", "-d", "--name", name,
       "-p", f"127.0.0.1:{port}:8083", "-p", f"127.0.0.1:{port + 1}:9090", *mounts, RELEASES[version][0])
    deadline = time.time() + 300
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port + 1}/readyz", timeout=5) as r:
                if r.status == 200:
                    break
        except (urllib.error.URLError, ConnectionError, OSError):
            pass
        time.sleep(1)
    else:
        sys.exit(f"run.py: {version} not ready after 300 s:\n" + sh("docker", "logs", name))
    for file, expected in model_files(version, model).items():
        actual = sh("docker", "exec", name, "sha256sum", file).split()[0]
        if actual != expected:
            sys.exit(f"run.py: {version} ships {file} with SHA-256 {actual}, expected {expected}")


def scan(url, text):
    """One /v1/scan call. Retries only when no HTTP answer came back."""
    data = text.encode("utf-8")
    for attempt in range(5):
        req = urllib.request.Request(url, data=data, method="POST",
                                     headers={"content-type": "text/plain; charset=utf-8"})
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=900) as r:
                body = json.load(r)
                return {"status": r.status, "kinds": sorted(body["kinds"]),
                        "ms": round(1000 * (time.monotonic() - t0))}
        except urllib.error.HTTPError as e:
            return {"status": e.code, "kinds": [], "ms": round(1000 * (time.monotonic() - t0))}
        except TimeoutError:
            break  # the server is still working on it: a retry only adds load
        except (urllib.error.URLError, ConnectionError, OSError) as e:
            if isinstance(getattr(e, "reason", None), TimeoutError):
                break
            time.sleep(2 ** attempt)
    return {"status": None, "kinds": [], "ms": None}


def load_pages(cache, ids):
    import pyarrow.parquet as pq  # only the BrowseSafe corpus needs it

    p = os.path.join(cache, *BROWSESAFE)
    t = pq.read_table(p, columns=["id", "content"])
    want = set(ids)
    return {i: c for i, c in zip(t.column("id").to_pylist(), t.column("content").to_pylist()) if i in want}


def vkey(v):
    return tuple(int(x) for x in v.split("."))


def main():
    if sys.argv[1:] == ["--list"]:
        print("\n".join(sorted(RELEASES, key=vkey)))
        return
    ap = argparse.ArgumentParser()
    ap.add_argument("version", choices=sorted(RELEASES))
    ap.add_argument("corpus_dir")
    ap.add_argument("results_dir")
    ap.add_argument("--cache", help="fetch.py cache dir (needed for browsesafe)")
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--port", type=int, default=28083)
    ap.add_argument("--only", choices=["prompts", "browsesafe"])
    ap.add_argument("--tag", help="suffix of the results folder, for a repeat run")
    ap.add_argument("--model", choices=sorted(MODELS), default="wolf-small")
    ap.add_argument("--rerun", action="store_true", help="measure again even when the saved results match")
    a = ap.parse_args()

    corpora = [c for c in ["prompts", "browsesafe"] if a.only in (None, c)
               and os.path.exists(os.path.join(a.corpus_dir, f"{c}.jsonl"))]
    out_dir = os.path.join(a.results_dir, a.version + (f"-{a.tag}" if a.tag else ""))
    os.makedirs(out_dir, exist_ok=True)
    name = f"voidwall-injection-fp-{a.model}-{a.version}"
    url = f"http://127.0.0.1:{a.port}/v1/scan?direction=request"

    config_sha = hashlib.sha256(open(os.path.join(HERE, MODELS[a.model]["config"]), "rb").read()).hexdigest()
    meta_path = os.path.join(out_dir, "meta.json")
    meta = json.load(open(meta_path)) if os.path.exists(meta_path) else {}
    # What makes two results files the same run. Older meta.json files hold these only
    # at the top level, written by the run of every corpus in the folder, and a run
    # without --model was always wolf-small.
    def provenance(corpus_sha):
        return {"corpus_sha256": corpus_sha, "model": a.model, "config_sha256": config_sha,
                "image": RELEASES[a.version][0]}

    def recorded(corpus):
        m = meta.get(corpus, {})
        return {"corpus_sha256": m.get("corpus_sha256"),
                "model": m.get("model", meta.get("model", "wolf-small")),
                "config_sha256": m.get("config_sha256", meta.get("config_sha256")),
                "image": m.get("image", meta.get("image"))}

    todo = []
    for corpus in corpora:
        src = os.path.join(a.corpus_dir, f"{corpus}.jsonl")
        corpus_sha = hashlib.sha256(open(src, "rb").read()).hexdigest()
        dest = os.path.join(out_dir, f"{corpus}.jsonl")
        if not a.rerun and os.path.exists(dest) and recorded(corpus) == provenance(corpus_sha):
            print(f"{a.version} {corpus}: same corpus, model, config and image, kept", flush=True)
        else:
            todo.append((corpus, src, corpus_sha, dest))
    if not todo:
        return

    start(a.version, a.model, a.cache, a.port, name)
    try:
        meta.update({"version": a.version, "cpus": os.cpu_count(),
                     "cpu": next((l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")), "?")})
        for corpus, src, corpus_sha, dest in todo:
            rows = [json.loads(line) for line in open(src, encoding="utf-8")]
            if corpus == "browsesafe":
                if not a.cache:
                    sys.exit("run.py: the browsesafe corpus needs --cache")
                pages = load_pages(a.cache, [r["page_id"] for r in rows])
                for r in rows:
                    r["text"] = pages[r["page_id"]]
            t0 = time.time()
            done = 0

            def one(r):
                res = scan(url, r["text"])
                out = {k: r[k] for k in ["id", "set", "pool", "base", "transform", "since"]}
                out["latin"] = r.get("latin", True)
                out.update(res)
                out["flagged"] = "PROMPT_INJECTION" in res["kinds"]
                out["bytes"] = len(r["text"].encode("utf-8"))
                return out

            with cf.ThreadPoolExecutor(a.workers) as ex, open(dest + ".part", "w", encoding="utf-8") as f:
                for out in ex.map(one, rows):
                    f.write(json.dumps(out, sort_keys=True) + "\n")
                    done += 1
                    if done % 1000 == 0 or done == len(rows):
                        print(f"{a.version} {corpus}: {done}/{len(rows)} in {time.time() - t0:.0f} s", flush=True)
            results = [json.loads(line) for line in open(dest + ".part")]
            bad = [r for r in results if r["status"] != 200]
            if bad:
                sys.exit(f"run.py: {len(bad)} rows got no 200 answer (first: {bad[0]['id']} {bad[0]['status']}); "
                         f"left in {dest}.part")
            os.replace(dest + ".part", dest)
            meta[corpus] = {"rows": len(rows), "seconds": round(time.time() - t0), "workers": a.workers,
                            "model_files": model_files(a.version, a.model), **provenance(corpus_sha),
                            "finished": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")}
            with open(meta_path, "w") as f:
                json.dump(meta, f, indent=2, sort_keys=True)
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


if __name__ == "__main__":
    main()
