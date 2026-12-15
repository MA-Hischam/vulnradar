"""Version comparison used to decide whether an installed version is affected.

NVD describes affected software either with an exact version or with a range
(versionStartIncluding / versionStartExcluding / versionEndIncluding /
versionEndExcluding). Real-world version strings are messy ("120.0.6099.109",
"23.01", "1.0rc2"), so we compare them token by token:
numbers numerically, letters alphabetically, and a release ranks above a
pre-release with the same numbers ("1.0" > "1.0beta").
"""
from __future__ import annotations

import re

_TOKEN = re.compile(r"\d+|[a-z]+")


def _tokens(version: str) -> list[int | str]:
    out: list[int | str] = []
    for t in _TOKEN.findall(version.lower()):
        out.append(int(t) if t.isdigit() else t)
    return out


def compare(a: str, b: str) -> int:
    """Return -1, 0 or 1 like a classic cmp()."""
    ta, tb = _tokens(a), _tokens(b)
    for i in range(max(len(ta), len(tb))):
        x = ta[i] if i < len(ta) else None
        y = tb[i] if i < len(tb) else None
        # a missing number counts as 0 (1.2 == 1.2.0); missing vs. letters means
        # the shorter one is the release and therefore newer (1.0 > 1.0beta)
        if x is None:
            if isinstance(y, str):
                return 1
            x = 0
        if y is None:
            if isinstance(x, str):
                return -1
            y = 0
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        if isinstance(x, str) and isinstance(y, str):
            return -1 if x < y else 1
        # number vs. letters: the numbered (release) side is newer
        return 1 if isinstance(x, int) else -1
    return 0


def is_affected(
    version: str,
    exact: str | None = None,
    start_incl: str | None = None,
    start_excl: str | None = None,
    end_incl: str | None = None,
    end_excl: str | None = None,
) -> bool:
    """True if `version` falls into the NVD match criteria described by the other args."""
    version = (version or "").strip()
    if not version:
        return False
    if exact:
        return compare(version, exact) == 0
    if not any([start_incl, start_excl, end_incl, end_excl]):
        # "cpe:...:product:*" without bounds means every version is affected
        return True
    if start_incl and compare(version, start_incl) < 0:
        return False
    if start_excl and compare(version, start_excl) <= 0:
        return False
    if end_incl and compare(version, end_incl) > 0:
        return False
    if end_excl and compare(version, end_excl) >= 0:
        return False
    return True
