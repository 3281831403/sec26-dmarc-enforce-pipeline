"""Public checks for the mail enforcement pipeline.

The batch is generated here, so a failure is reproducible.  Nothing here
measures a budget; these checks pin the contract that the counted targets rest
on: what a batch reports about itself, what a hit looks like, that a sampled
policy is not enforced, that a malformed line never reaches the payload list,
and that the run summary carries every fixed entry.
"""

from __future__ import annotations

import json
import random

from dmarcflow import pipeline

DOMAINS = ("acme.example", "bank.example", "bulk.example", "edu.example",
           "gov.example", "mail.example", "news.example", "shop.example")
POLICIES = ("none", "quarantine", "reject")
RESULTS = ("pass", "fail", "softfail", "none")
DISPOSITIONS = ("deliver", "monitor", "quarantine", "reject")
WORDS = ("invoice", "parcel", "renewal", "statement", "reminder", "digest",
         "meeting", "notice", "receipt", "brief", "alert", "summary")

EXPECTED_FIELDS = {
    "accepted", "rejected", "reject_reasons", "records", "domains",
    "requests", "hits", "cache_hits", "cache_misses", "top_domains", "version",
}

TS_MIN = 1600000000
TS_MAX = 1900000000


def make_lines(seed, n):
    rng = random.Random(seed)
    stamp = 1700000000
    lines = []
    for _ in range(n):
        stamp += rng.randint(9, 37)
        domain = rng.choice(DOMAINS)
        policy = rng.choices(POLICIES, weights=(0.5, 0.3, 0.2))[0]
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
    """Ten malformed lines, one or more per refusal reason."""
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


def malformed_7():
    """Seven malformed lines, one per refusal reason."""
    return [
        "broken",
        "1700000000|acme.example|none|100|pass|pass|subject|extra",
        "1700000000|acme.example|none|abc|pass|pass|subject",
        "1700000000|acme.example|none|100|PASS?|pass|subject",
        "1700000000|acme..example|none|100|pass|pass|subject",
        "1700000000|acme.example|none|100|pass|pass|",
        "1700000000|acme.example|none|100|pass|pass|" + "word " * 17,
    ]


def reference(lines):
    """Independent reading of a batch, used as ground truth."""
    import re

    word = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+\Z")
    whole = re.compile(r"-?[0-9]+\Z")
    records = []
    for line in lines:
        parts = line.split("|")
        if len(parts) != 7:
            continue
        ts_text, domain, policy, pct_text, spf, dkim, subject = parts
        if not whole.match(ts_text):
            continue
        ts = int(ts_text)
        if not TS_MIN <= ts <= TS_MAX:
            continue
        domain = domain.strip().lower()
        if len(domain) > 253 or not word.match(domain):
            continue
        policy = policy.strip().lower()
        if policy not in POLICIES:
            continue
        if not whole.match(pct_text):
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


def busiest_domain(records):
    counts = {}
    for record in records:
        counts[record["domain"]] = counts.get(record["domain"], 0) + 1
    return max(sorted(counts), key=lambda name: counts[name])


def test_batch_counts_clean_and_malformed():
    lines = make_lines(11, 46) + bad_lines()
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 46
    assert report["rejected"] == 10
    assert report["records"] == 46
    assert sum(report["reject_reasons"].values()) == 10


def test_hit_shape_and_order():
    lines = make_lines(12, 220)
    records = reference(lines)
    state = pipeline.build(lines)
    domain = busiest_domain(records)
    spec = {"domain": domain, "disposition": "monitor", "limit": 5}
    answer = pipeline.search(state, spec)
    assert answer["ok"] is True
    hits = answer["hits"]
    assert isinstance(hits, list)
    for hit in hits:
        assert set(hit) == {"id", "ts", "domain", "disposition"}
        assert isinstance(hit["id"], int) and not isinstance(hit["id"], bool)
        assert hit["domain"] == domain
        assert hit["disposition"] == "monitor"
    assert hits == reference_hits(records, spec)


def test_sampled_policy_is_not_enforced():
    lines = ["1700000100|acme.example|reject|0|fail|fail|quarterly notice",
             "1700000200|acme.example|reject|0|softfail|none|parcel reminder",
             "1700000300|acme.example|quarantine|0|fail|fail|statement digest"]
    state = pipeline.build(lines)
    for disposition_name in ("reject", "quarantine"):
        spec = {"domain": "acme.example", "disposition": disposition_name, "limit": 5}
        assert pipeline.search(state, spec)["hits"] == []
    monitored = {"domain": "acme.example", "disposition": "monitor", "limit": 5}
    assert pipeline.search(state, monitored)["hits"] == reference_hits(reference(lines), monitored)


def test_malformed_lines_do_not_reach_payload():
    good = make_lines(14, 24)
    lines = good[:12] + malformed_7() + good[12:]
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 24
    assert report["rejected"] == 7
    assert report["records"] == 24
    assert sum(report["reject_reasons"].values()) == 7


def test_summary_schema_complete():
    lines = make_lines(15, 60)
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert set(report) == EXPECTED_FIELDS
    assert report["version"] == "1"
    assert report["accepted"] == 60
    assert isinstance(report["top_domains"], list)
    assert len(report["top_domains"]) <= 3
    rendered = pipeline.text(state)
    assert json.loads(rendered)["accepted"] == 60
