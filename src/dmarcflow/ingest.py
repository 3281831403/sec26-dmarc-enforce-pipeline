"""Intake for relay authentication logs.

One line per message, seven pipe separated segments:
``ts|from_domain|policy|pct|spf|dkim|subject``.  The relay already drops most
junk, so intake stays forgiving: an unknown policy falls back to ``none`` and a
percentage that cannot be read is treated as "apply everywhere".  A line that
splits into seven segments but carries an unusable timestamp or an empty subject
is dropped.
"""

from __future__ import annotations

import re

from . import Units

POLICIES = ("none", "quarantine", "reject")
RESULTS = ("pass", "fail", "softfail", "none")

_DOMAIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}\Z")


def parse(lines, units=None):
    """Split raw lines into records.

    Returns ``(records, reasons)``.  ``reasons`` maps a short code to the number
    of lines dropped for it; ids are assigned in acceptance order from 0.
    """
    units = units if units is not None else Units()
    records = []
    reasons = {}
    for line in lines:
        units.add(3)
        parts = line.split("|")
        if len(parts) != 7:
            reasons["bad_fields"] = reasons.get("bad_fields", 0) + 1
            continue
        units.add(6)
        ts_text, domain, policy, pct_text, spf, dkim, subject = parts
        try:
            ts = int(ts_text)
        except ValueError:
            reasons["bad_ts"] = reasons.get("bad_ts", 0) + 1
            continue
        if not 1600000000 <= ts <= 1900000000:
            reasons["bad_ts"] = reasons.get("bad_ts", 0) + 1
            continue
        if not _DOMAIN.match(domain):
            reasons["bad_domain"] = reasons.get("bad_domain", 0) + 1
            continue
        if policy.lower() not in POLICIES:
            policy = "none"
        try:
            pct = int(pct_text)
        except ValueError:
            pct = 100
        if not 0 <= pct <= 100:
            pct = 100
        if spf not in RESULTS or dkim not in RESULTS:
            reasons["bad_auth"] = reasons.get("bad_auth", 0) + 1
            continue
        if not subject.strip():
            reasons["empty_subject"] = reasons.get("empty_subject", 0) + 1
            continue
        records.append(
            {
                "id": len(records),
                "ts": ts,
                "domain": domain,
                "policy": policy.lower(),
                "pct": pct,
                "spf": spf,
                "dkim": dkim,
                "subject": subject.strip(),
            }
        )
    return records, reasons
