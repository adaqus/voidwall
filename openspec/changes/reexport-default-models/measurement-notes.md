# Measurement notes

One-time measurements made before apply, in throwaway scripts. They are recorded here and
are not gates of this change.

## Host and runtime

AMD Ryzen 5 7600X (AVX-512), ONNX Runtime 1.28.0 (Python wheel), torch 2.15.0+cpu,
transformers 5.24.0, onnx 1.24.0, Python 3.14.4.

## Latency (ONNX Runtime, 3 intra-op threads, spinning off, level 3)

Median of 20 runs after 3 warm-ups, repeated 3 times; change against today's graph. The
converted graph is the full design: dense attention up to 448 tokens, banded above, and
`SkipLayerNormalization`.

| Tokens | wolf-small (fp32) | bards-v2 (INT8) |
|---|---|---|
| 16 | −5% | −4% |
| 40 | −4% | −9% |
| 128 | −5% | −11% |
| 512 | −6% | −14% |
| 2048 | −34% | — (512 is its window) |

Where the gain comes from:

| | `SkipLayerNormalization` only | + banded attention |
|---|---|---|
| wolf-small, 2048 tokens | −1.9% | −34% |
| wolf-small, 512 tokens | −3.4% | −6% |
| bards-v2, 512 tokens | −11.0% | −14% |

The `If` between the two paths costs about 2–3% against a banded-only graph at 512 and
2048 tokens. A banded-only graph is up to 53% slower than today's at 16 tokens, which is
why the dense path exists. Banding and dense cross at about 448 tokens for both models.

## Chat replay through the proxy

The first 19 turns of a real Claude Code session, replayed through the reverse proxy
(`openai-chat` route, echo upstream) by one client, 3 runs. The release binary of the
verdict-cache change, with the four default guards.

| | Today's graphs | Converted graphs | Change |
|---|---|---|---|
| Total, verdict cache off | 259.6 s | 202.7 s | −21.9% |
| Total, verdict cache on | 24.4 s | 19.0 s | −22.4% |
| Turn 1 (about 40 tokens) | 35.7 ms | 36.2 ms | within run noise |

All 228 requests answered 200, with the same cache hits and misses as today's graphs.

## Reproducibility

The conversion gave bit-identical outputs, every intermediate file included, on the
developer host and on three GitHub runners: AMD EPYC 9V45 (AVX-512), Intel Xeon 6973P-C
(AVX-512, AMX), and AMD EPYC 7763 (AVX2 only). It took 82 s on the host and 85–106 s on
the runners, with a peak of 6.4 GB of RAM.

## Precision

- wolf-small (fp32): logits differ from the original's by at most 3.7e-5 on the parity
  text set, with no decision change at threshold 0.9.
- bards-v2 (fp32): logits differ by at most 2.1e-3 and per-token probabilities by at most
  1.1e-4, with no change of the top label on any token of the parity text set.
- bards-v2 (INT8): today's graph against the converted graph on AI4Privacy
  `pii-masking-300k`, the first 1000 rows of each of the six train files as single inputs
  (all 448 tokens or fewer, so the dense path), and later rows joined into 900 windows of
  512 tokens (the band path). The score is label-agnostic: the characters inside a
  predicted non-O token, against the characters inside gold spans.

| Input set | Inputs | Token label agreement | Precision Δ | Recall Δ | F1 Δ |
|---|---|---|---|---|---|
| Single rows (dense path) | 5998 | 98.95% | −0.01 pp | −0.04 pp | −0.02 pp |
| 512-token windows (band path) | 900 | 98.95% | −0.02 pp | +0.04 pp | +0.01 pp |

For comparison, today's INT8 graph agrees with its own fp32 graph on 98.75% of the tokens
of the parity text set, so the changed labels are within INT8 rounding noise.

Not measured: whether a changed token keeps its PII type (the score ignores labels), the
`pii_ml` guard's threshold and validators, and the wolf-small injection-fp eval.

## Apply, section 1 (2026-12-23, `crates/voidwall-ml/export/convert.py`)

The conversion gave the same bytes on the developer host and in the pinned `python:3.14.4`
image. It took about 60 s with a peak of 6.6 GB of RAM.

Largest differences:

| Comparison | wolf-small | bards-v2 |
|---|---|---|
| PyTorch dense path against Hugging Face, logits | 0 | 0 |
| PyTorch band path against Hugging Face, logits | 3.3e-6 | 4.5e-5 |
| Converted fp32 graph against PyTorch, parity text set | 1.6e-6 (unit score) | 1.22e-4 (pooled probability) |

The inputs of the first two rows are 7, 64, 100, 129, and 512 tokens, and 129 and 512
tokens with padding. The Hugging Face reference uses `attn_implementation="eager"`, which
computes attention as the dense path does. Hugging Face's default (`sdpa`) differs from
its own `eager` by up to 9.5e-5 on bards-v2 logits, and both paths differ from it by up to
1.8e-4.

A branch of the `If` holds no initializer and no weight. It does hold constants of 1 KiB
or more that are not weights: the fixed 64x192 band mask, and the zero biases of the two
`LayerNormalization` nodes, which today's graphs have too.

Memory (task 1.6): the v0.13.0 release image on 12 CPUs, with the converted graphs mounted
over its default models. The load is 48 `/v1/scan` requests of 16 KB of generated English
text, 12 at a time, read with `docker stats`. Two runs each.

| Graphs | Memory when ready | Memory after load | Time of the load |
|---|---|---|---|
| Today's | 1.81–1.82 GiB | 3.65 GiB | 164 s |
| Converted | 2.10–2.14 GiB | 3.70 GiB | 124–125 s |

The figure is under the 4 GiB limit. Memory when ready is about 0.3 GiB higher than with
today's graphs; the cause is not measured.

The image of task 1.1, which task 3.1 puts in `docker/fetch-models.sh`:
`python:3.14.4@sha256:4a15376f41633421c86c2dda11809afb72b9fa945f6b731e1dffc143e373fc5f`

## Apply, section 4

Task 4.2. Host: Ryzen 5 7600X, 12 CPUs, not idle (other programs ran). Image:
`voidwall:reexport` (pinned converted graphs) with the branch binary built in a
`rust:<host version>-trixie` container. 0.13.0 is the released image, same script. Two runs
of each setup. Load: 48 requests of 16 KB, 12 at a time. Speed: median of 5, one at a time.

| Setup | Image | Ready | After load | Peak (cgroup) |
|---|---|---|---|---|
| 12 CPUs | new | 1.94-2.12 GiB | 3.70 GiB | 3.77-3.96 GiB |
| 12 CPUs | 0.13.0 | 1.85 GiB | 3.65 GiB | 3.91-3.92 GiB |
| `--cpus=4` | new | 1.76-1.84 GiB | 2.17 GiB | 2.38-2.46 GiB |
| `--cpus=4` | 0.13.0 | 1.73-2.55 GiB | 2.16-2.98 GiB | 2.43-3.32 GiB |

| 12 CPUs, one request | 1 KB | 4 KB | 16 KB | Startup |
|---|---|---|---|---|
| new | 0.08 s | 0.39-0.44 s | 2.2-2.5 s | 13.7-14.3 s |
| 0.13.0 | 0.08 s | 0.47 s | 3.1-3.2 s | 10.7-10.8 s |

With `--cpus=4` the load gets 500 "model pool is overloaded" in both images: 16 of 48
(new), 20 of 48 (0.13.0).
