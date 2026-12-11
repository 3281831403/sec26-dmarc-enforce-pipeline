"""Print the current value of every counted target next to its threshold.

Run from the repository root::

    python tools/bench.py

The batch is generated here, so the numbers move only when the implementation
moves.  Every line is one target: current value, comparison, threshold, verdict.
"""

from __future__ import annotations

import gc
import json
import random
import re
import sys
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dmarcflow import Units, cache, index, pipeline, query  # noqa: E402

DOMAINS = ("acme.example", "bank.example", "bulk.example", "edu.example",
           "gov.example", "mail.example", "news.example", "shop.example")
POLICIES = ("none", "quarantine", "reject")
RESULTS = ("pass", "fail", "softfail", "none")
DISPOSITIONS = ("deliver", "monitor", "quarantine", "reject")
WORDS = ("invoice", "parcel", "renewal", "statement", "reminder", "digest",
         "meeting", "notice", "receipt", "brief", "alert", "summary")
POLICY_WEIGHTS = (0.5, 0.3, 0.2)

CORPUS = 400
BATCH_BAD = 20
QUERIES = 40
CAPACITY = 8

LARGE_CORPUS = 4000
LARGE_BAD = 200
LARGE_QUERIES = 400

ACC_MIN = 0.95
QUERY_MAX = 108
QUERY_ONE_MAX = 34
WARM_MAX = 0.05
BYTES_MAX = 11626
BUILD_MAX = 1218
LARGE_QUERY_MAX = 1628
LARGE_MEMORY_MAX = 3307059
ACCEPTED_EXPECT = CORPUS - BATCH_BAD

TS_MIN = 1600000000
TS_MAX = 1900000000
_TS = re.compile(r"[0-9]{10}\Z")
_WHOLE = re.compile(r"-?[0-9]+\Z")
_DOMAIN = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+\Z")


def make_lines(seed, n):
    rng = random.Random(seed)
    stamp = 1700000000
    lines = []
    for _ in range(n):
        stamp += rng.randint(9, 37)
        domain = rng.choice(DOMAINS)
        policy = rng.choices(POLICIES, weights=POLICY_WEIGHTS)[0]
        pct = rng.choice((0, 10, 25, 50, 100, 100, 100))
        spf = rng.choices(RESULTS, weights=(0.55, 0.22, 0.13, 0.10))[0]
        dkim = rng.choices(RESULTS, weights=(0.50, 0.28, 0.12, 0.10))[0]
        subject = " ".join(rng.choices(WORDS, k=rng.randint(2, 5)))
        if rng.random() < 0.18:
            domain = domain.upper()
        if rng.random() < 0.12:
            policy = policy.upper()
        if rng.random() < 0.12:
            spf = spf.upper()
        if rng.random() < 0.12:
            dkim = dkim.upper()
        lines.append("%d|%s|%s|%d|%s|%s|%s" % (stamp, domain, policy, pct, spf, dkim, subject))
    return lines


def bad_lines():
    return [
        "not-a-relay-line",
        "1700000000|acme.example|none|100|pass",
        "1700000000|acme.example|none|100|pass|pass|subject|extra",
        "170000000|acme.example|none|100|pass|pass|subject",
        "1550000000|acme.example|none|100|pass|pass|subject",
        "1700000000|acme.example|bogus|100|pass|pass|subject",
        "1700000000|acme.example|none|101|pass|pass|subject",
        "1700000000|acme.example|none|100|weird|pass|subject",
        "1700000000|acme..example|none|100|pass|pass|subject",
        "1700000000|acme.example|none|100|pass|pass|   ",
    ]


def reference(lines):
    records = []
    for line in lines:
        parts = line.split("|")
        if len(parts) != 7:
            continue
        ts_text, domain, policy, pct_text, spf, dkim, subject = parts
        if not _WHOLE.match(ts_text):
            continue
        ts = int(ts_text)
        if not TS_MIN <= ts <= TS_MAX:
            continue
        domain = domain.strip().lower()
        if len(domain) > 253 or not _DOMAIN.match(domain):
            continue
        policy = policy.strip().lower()
        if policy not in POLICIES:
            continue
        if not _WHOLE.match(pct_text):
            continue
        pct = int(pct_text)
        if not 0 <= pct <= 100:
            continue
        spf = spf.strip().lower()
        dkim = dkim.strip().lower()
        if spf not in RESULTS or dkim not in RESULTS:
            continue
        subject = " ".join(subject.split())
        if not subject or len(subject) > 80:
            continue
        records.append({"id": len(records), "ts": ts, "domain": domain,
                        "policy": policy, "pct": pct, "spf": spf, "dkim": dkim,
                        "subject": subject})
    return records


def bucket(domain):
    return sum((position + 1) * ord(char) for position, char in enumerate(domain)) % 100


def disposition(record):
    if record["spf"] == "pass" or record["dkim"] == "pass":
        return "deliver"
    if record["policy"] == "none":
        return "monitor"
    if bucket(record["domain"]) >= record["pct"]:
        return "monitor"
    return record["policy"]


def reference_hits(records, spec):
    wanted = [record for record in records
              if record["domain"] == spec["domain"]
              and disposition(record) == spec["disposition"]]
    wanted.sort(key=lambda record: (-record["ts"], record["id"]))
    return [{"id": record["id"], "ts": record["ts"], "domain": record["domain"],
             "disposition": spec["disposition"]} for record in wanted[: spec["limit"]]]


def make_specs(seed, n, limit=5):
    rng = random.Random(seed)
    return [{"domain": rng.choice(DOMAINS),
             "disposition": rng.choice(DISPOSITIONS),
             "limit": limit} for _ in range(n)]


def f1(got, want):
    got_ids = {hit["id"] for hit in got}
    want_ids = {hit["id"] for hit in want}
    if not want_ids:
        return 1.0 if not got_ids else 0.0
    if not got_ids:
        return 0.0
    common = len(got_ids & want_ids)
    if not common:
        return 0.0
    precision = common / len(got_ids)
    recall = common / len(want_ids)
    return 2 * precision * recall / (precision + recall)


def batch_with_rejects(seed, total, bad):
    good = make_lines(seed, total - bad)
    half = len(good) // 2
    noisy = bad_lines() * (bad // len(bad_lines()))
    return good[:half] + noisy + good[half:]


def rows():
    out = []
    random.seed(20261119)
    lines = batch_with_rejects(21, CORPUS, BATCH_BAD)
    reference_records = reference(lines)

    build_units = Units()
    state = pipeline.build(lines, capacity=CAPACITY, units=build_units)
    out.append(("ingest+build ops", build_units.used, "<=", BUILD_MAX))

    report = pipeline.summarize(state)
    out.append(("accepted count", report["accepted"], "==", ACCEPTED_EXPECT))

    data = index.serialize(state["index"])
    out.append(("serialized bytes", len(data), "<=", BYTES_MAX))

    specs = make_specs(31, QUERIES)
    scores = [f1(pipeline.search(state, spec)["hits"], reference_hits(reference_records, spec))
              for spec in specs]
    out.append(("mean f1", round(sum(scores) / len(scores), 4), ">=", ACC_MIN))

    state2 = pipeline.build(lines, capacity=CAPACITY)
    for spec in specs:
        pipeline.search(state2, spec)
    out.append(("query ops (40)", state2["units"].used, "<=", QUERY_MAX))

    state3 = pipeline.build(lines, capacity=CAPACITY)
    for spec in make_specs(32, QUERIES, limit=1):
        pipeline.search(state3, spec)
    out.append(("query ops (limit 1)", state3["units"].used, "<=", QUERY_ONE_MAX))

    large_lines = batch_with_rejects(71, LARGE_CORPUS, LARGE_BAD)
    large_reference = reference(large_lines)
    large_state = pipeline.build(large_lines, capacity=CAPACITY)
    large_specs = make_specs(201, LARGE_QUERIES)
    large_scores = [f1(pipeline.search(large_state, spec)["hits"],
                       reference_hits(large_reference, spec)) for spec in large_specs]
    out.append(("10x mean f1", round(sum(large_scores) / len(large_scores), 4), ">=", ACC_MIN))
    out.append(("10x query ops", large_state["units"].used, "<=", LARGE_QUERY_MAX))

    memory_lines = batch_with_rejects(72, LARGE_CORPUS, LARGE_BAD)
    memory_specs = make_specs(202, LARGE_QUERIES)
    gc.collect()
    tracemalloc.start()
    memory_state = pipeline.build(memory_lines, capacity=CAPACITY)
    for spec in memory_specs[:100]:
        pipeline.search(memory_state, spec)
    payload = index.serialize(memory_state["index"])
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    out.append(("10x peak memory", peak, "<=", LARGE_MEMORY_MAX))

    state4 = pipeline.build(lines, capacity=CAPACITY)
    warm_specs = [{"domain": DOMAINS[position % len(DOMAINS)],
                   "disposition": DISPOSITIONS[position % len(DISPOSITIONS)],
                   "limit": 5} for position in range(8)]
    before = state4["units"].used
    first = [pipeline.search(state4, spec)["hits"] for spec in warm_specs]
    first_cost = state4["units"].used - before
    before = state4["units"].used
    second = [pipeline.search(state4, spec)["hits"] for spec in warm_specs]
    second_cost = state4["units"].used - before
    ratio = 1.0 if not first_cost else second_cost / first_cost
    out.append(("warm/cold ops ratio", round(ratio, 3), "<=", WARM_MAX))
    out.append(("warm answers wrong",
                sum(1 for spec, hits in zip(warm_specs, second)
                    if f1(hits, reference_hits(reference_records, spec)) < 1.0), "==", 0))

    cold = pipeline.build(lines, capacity=CAPACITY)
    mismatches = 0
    for spec in specs[:12]:
        want = reference_hits(reference_records, spec)
        first_hits = pipeline.search(cold, spec)["hits"]
        second_hits = pipeline.search(cold, spec)["hits"]
        if first_hits != second_hits or f1(first_hits, want) < 1.0:
            mismatches += 1
    out.append(("consistency mismatches", mismatches, "==", 0))

    malformed_state = pipeline.build(bad_lines())
    bad_report = pipeline.summarize(malformed_state)
    out.append(("malformed rejected", bad_report["rejected"], "==", 10))

    probe = pipeline.build(make_lines(22, 80), capacity=CAPACITY)
    snapshot = (pipeline.text(probe), index.serialize(probe["index"]))
    leaked = 0
    for spec in (
        {"domain": "ACME.EXAMPLE", "disposition": "monitor", "limit": 5},
        {"domain": "acme.example", "disposition": "block", "limit": 5},
        {"domain": "acme.example", "disposition": "monitor", "limit": 0},
        {"domain": "acme.example", "disposition": "monitor", "limit": 51},
        {"domain": "acme.example", "disposition": "monitor", "limit": True},
        {"domain": "", "disposition": "monitor", "limit": 5},
        {"domain": 7, "disposition": "monitor", "limit": 5},
        {"domain": "acme.example", "limit": 5},
        {"domain": "acme.example", "disposition": "monitor"},
        {"domain": "acme.example", "disposition": "monitor", "limit": 5, "extra": 1},
        "not a condition",
    ):
        try:
            answer = pipeline.search(probe, spec)
            if answer.get("ok"):
                leaked += 1
        except Exception:
            leaked += 1
    if (pipeline.text(probe), index.serialize(probe["index"])) != snapshot:
        leaked += 1
    out.append(("bad requests accepted", leaked, "==", 0))

    one = pipeline.build(make_lines(23, CORPUS), capacity=CAPACITY)
    two = pipeline.build(make_lines(23, CORPUS), capacity=CAPACITY)
    out.append(("identical bytes", 1 if index.serialize(one["index"]) == index.serialize(two["index"]) else 0, "==", 1))
    out.append(("identical summary", 1 if pipeline.text(one) == pipeline.text(two) else 0, "==", 1))
    return out


def main():
    print("%-24s %14s %5s %-10s %s" % ("target", "value", "", "threshold", "verdict"))
    failures = 0
    try:
        measured = rows()
    except Exception as exc:  # pragma: no cover - the initial build can raise
        print("measurement failed: %r" % (exc,))
        return 1
    for name, value, op, limit in measured:
        if op == "<=":
            ok = value <= limit
        elif op == ">=":
            ok = value >= limit
        else:
            ok = value == limit
        failures += 0 if ok else 1
        print("%-24s %14s %5s %-10s %s" % (name, value, "", op + " " + str(limit), "PASS" if ok else "FAIL"))
    print("\n%d/%d targets met" % (len(measured) - failures, len(measured)))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
