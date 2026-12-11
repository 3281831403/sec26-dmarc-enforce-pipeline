"""DMARC enforcement pipeline.

Stages exchange plain dicts.  The shapes below are the public contract::

    Record = {"id": int, "ts": int, "domain": str, "policy": str, "pct": int,
              "spf": str, "dkim": str, "subject": str}
    Hit    = {"id": int, "ts": int, "domain": str, "disposition": str}
    Spec   = {"domain": str, "disposition": str, "limit": int}

Disposition names are deliver, monitor, quarantine and reject.  Abstract work is
counted by the caller supplied Units object: a stage adds one unit per item it
touches, and no module keeps a module level counter, so accounting stays
reproducible across runs.
"""

__all__ = ["Units", "__version__"]

__version__ = "1"


class Units:
    """Accumulates abstract work units."""

    __slots__ = ("used",)

    def __init__(self):
        self.used = 0

    def add(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.used += amount

    def reset(self):
        self.used = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Units(used=%d)" % self.used
