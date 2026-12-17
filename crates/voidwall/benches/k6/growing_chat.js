// Scenario: Growing Chat — the verdict cache on a conversation
//
// Each virtual user holds a chat that grows by one turn per request, as a chat
// client sends it: the whole history every time. On an `openai-chat` route each
// message is one unit, so with the verdict cache on, every message but the
// newest is answered from the cache. After MAX_TURNS the user starts a new chat
// with new text, so the cache also sees misses at the steady state.
//
// The messages hold no PII and no injection, so every request is forwarded
// and the latency is the scan cost of the whole history.
//
// setup() and teardown() read voidwall_verdict_cache_lookups_total on the
// admin port and print the hit ratio of the run. With the cache off, the
// family has no sample and the ratio prints as n/a.
//
// Usage (dev stack, see docs/dev/load-testing.md § 8):
//   k6 run crates/voidwall/benches/k6/growing_chat.js
//
// Env vars:
//   PROXY_URL  - proxy base URL          (default: http://127.0.0.1:8082)
//   ADMIN_URL  - admin base URL          (default: http://127.0.0.1:9090)
//   DURATION   - run duration            (default: 2m)
//   VUS        - concurrent virtual users (default: 8)
//   MAX_TURNS  - user turns per chat      (default: 10)

import http from "k6/http";
import { check } from "k6";
import { Trend, Counter } from "k6/metrics";

const PROXY_URL = __ENV.PROXY_URL || "http://127.0.0.1:8082";
const ADMIN_URL = __ENV.ADMIN_URL || "http://127.0.0.1:9090";
const DURATION = __ENV.DURATION || "2m";
const VUS = parseInt(__ENV.VUS || "8");
const MAX_TURNS = parseInt(__ENV.MAX_TURNS || "10");

const latency = new Trend("growing_chat_latency", true);
const errors = new Counter("error_count");

export const options = {
  discardResponseBodies: true,
  scenarios: {
    growing_chat: {
      executor: "constant-vus",
      vus: VUS,
      duration: DURATION,
    },
  },
  thresholds: {
    http_req_failed: ["rate<0.01"],
  },
};

const WORDS = (
  "the project plan needs a short review before the team meeting on the next " +
  "release we should check the build times and the test results then write a " +
  "summary for the weekly report about the garden the weather and the new " +
  "kitchen table that arrived late because the delivery truck had a flat tyre"
).split(" ");

// A deterministic sentence of about 60 words for one (vu, chat, turn, role).
function sentence(vu, chat, turn, role) {
  let seed = vu * 1000003 + chat * 10007 + turn * 101 + role;
  const out = [`chat ${vu}-${chat} turn ${turn}:`];
  for (let i = 0; i < 60; i++) {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    out.push(WORDS[seed % WORDS.length]);
  }
  return out.join(" ") + ".";
}

let chat = 0;
let turn = 0;

export default function () {
  if (turn === MAX_TURNS) {
    chat += 1;
    turn = 0;
  }
  turn += 1;

  const messages = [{ role: "system", content: "You are a helpful assistant." }];
  for (let t = 1; t <= turn; t++) {
    messages.push({ role: "user", content: sentence(__VU, chat, t, 0) });
    if (t < turn) {
      messages.push({ role: "assistant", content: sentence(__VU, chat, t, 1) });
    }
  }
  const body = JSON.stringify({ model: "bench", messages });

  const res = http.post(`${PROXY_URL}/v1/chat/completions`, body, {
    headers: { "Content-Type": "application/json" },
  });
  latency.add(res.timings.duration);
  check(res, { "forwarded": (r) => r.status === 200 }) || errors.add(1);
}

// Sum of voidwall_verdict_cache_lookups_total by result.
function lookups() {
  const text = http.get(`${ADMIN_URL}/metrics`, { responseType: "text" }).body;
  const totals = { hit: 0, miss: 0 };
  for (const line of text.split("\n")) {
    if (!line.startsWith("voidwall_verdict_cache_lookups_total{")) continue;
    const result = /result="(hit|miss)"/.exec(line);
    if (result) totals[result[1]] += parseFloat(line.split(" ").pop());
  }
  return totals;
}

export function setup() {
  return lookups();
}

export function teardown(before) {
  const after = lookups();
  const hits = after.hit - before.hit;
  const misses = after.miss - before.miss;
  const ratio = hits + misses > 0 ? (hits / (hits + misses)).toFixed(3) : "n/a";
  console.log(`verdict cache lookups: hits=${hits} misses=${misses} hit_ratio=${ratio}`);
}
