"""Permission gate (spec F2) — the hard rule, enforced in code, never by prompt.

Fail-closed (hard): an unknown probe class, or a site whose permission is
missing/invalid (not in {'safe', 'full'}), is always ``Deny`` with a
one-line reason. The gate can never default to allow.

Probe classes and their allowed permissions:

=============  ===========================
probe class    permissions
=============  ===========================
recon          safe, full
poc_safe       safe, full
exploit_verify full only
=============  ===========================
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

VALID_PERMISSIONS = ("safe", "full")

#: probe class -> permissions that may run it (the only allow path)
ALLOW_MATRIX: dict[str, tuple[str, ...]] = {
    "recon": ("safe", "full"),
    "poc_safe": ("safe", "full"),
    "exploit_verify": ("full",),
}


@dataclass(frozen=True)
class Allow:
    """Gate decision: the probe may run against the site."""

    probe_class: str


@dataclass(frozen=True)
class Deny:
    """Gate decision: the probe must NOT run; one-line reason."""

    probe_class: str
    reason: str


Decision = Allow | Deny


def _permission_of(site: Any) -> Any:
    """Read a site's permission without trusting the shape of ``site``."""
    if isinstance(site, dict):
        return site.get("permission")
    return getattr(site, "permission", None)


class Gate:
    """Static permission gate. Every check is fail-closed."""

    @staticmethod
    def check(site: Any, probe_class: Any) -> Decision:
        # 1) unknown probe class -> deny (never guess at a new probe)
        if not isinstance(probe_class, str) or probe_class not in ALLOW_MATRIX:
            shown = probe_class if isinstance(probe_class, str) else type(probe_class).__name__
            return Deny(
                shown,
                "unknown probe class (valid: recon, poc_safe, exploit_verify); "
                "gate is fail-closed",
            )
        # 2) malformed site -> deny (missing or invalid permission)
        perm = _permission_of(site)
        if perm not in VALID_PERMISSIONS:
            shown_perm = "missing" if perm is None else f"invalid ({perm!r})"
            return Deny(
                probe_class,
                f"site permission is {shown_perm}; only 'safe' or 'full' is accepted",
            )
        # 3) explicit matrix
        if perm not in ALLOW_MATRIX[probe_class]:
            return Deny(
                probe_class,
                f"probe '{probe_class}' is restricted to permission 'full'; site is '{perm}'",
            )
        return Allow(probe_class)
