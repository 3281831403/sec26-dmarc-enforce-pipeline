"""Domain postings and disposition resolution.

Every accepted message is filed under its source domain when the index is built,
next to the disposition the receiver should apply.  A domain lookup therefore
touches only that domain's messages, which is what keeps a busy receiver from
rescanning the whole batch for every question.

Serialisation writes the whole structure as indented JSON.  It is easy to read
while the field names are still moving, and the build stamp helps when two dumps
have to be compared by hand.
"""

from __future__ import annotations

import json
import time

from . import Units

MAGIC = "DMX1"


def bucket(domain):
    """Stable 0..99 sample bucket for a domain."""
    return sum((position + 1) * ord(char) for position, char in enumerate(domain)) % 100


def disposition(record):
    """Disposition a receiver applies to one accepted record."""
    if record["spf"] == "pass" or record["dkim"] == "pass":
        return "deliver"
    return record["policy"] if record["policy"] != "none" else "monitor"


def build(records, units=None):
    """Build the domain index; work is charged per record filed."""
    units = units if units is not None else Units()
    by_domain = {}
    disp = []
    for record in records:
        units.add(2)
        disp.append(disposition(record))
        by_domain.setdefault(record["domain"], []).append(record["id"])
    return {
        "records": list(records),
        "disp": disp,
        "by_domain": by_domain,
        "domains": sorted(by_domain),
    }


def serialize(index):
    """Write the index out as bytes."""
    payload = {
        "magic": MAGIC,
        "built_at": round(time.time(), 6),
        "records": index["records"],
        "disp": index["disp"],
        "postings": {name: list(ids) for name, ids in index["by_domain"].items()},
    }
    return json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")


def deserialize(data):
    """Rebuild an index from :func:`serialize` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("magic") != MAGIC:
        raise ValueError("unknown index payload")
    records = payload["records"]
    by_domain = {}
    for record in records:
        by_domain.setdefault(record["domain"], []).append(record["id"])
    return {
        "records": records,
        "disp": list(payload["disp"]),
        "by_domain": by_domain,
        "domains": sorted(by_domain),
    }
