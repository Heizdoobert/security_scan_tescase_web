"""sites.json handling (spec F1): validation + atomic persistence.

Entry shape: {url, name, permission, notes, added_at}.
Invalid entries (bad URL, bad permission, duplicate url, duplicate name)
are rejected with a one-line reason naming the problem (CLI exits 1).
"""
from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from . import paths


class SiteError(Exception):
    """One-line, user-facing validation/usage error (exit 1, no traceback)."""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------- validation

def validate_url(url: Any) -> str:
    if not isinstance(url, str) or not url.strip():
        raise SiteError("url is empty; expected http(s)://host[/path]")
    url = url.strip()
    if any(ord(ch) < 0x20 or ch.isspace() for ch in url):
        raise SiteError(f"url contains whitespace (got: {url!r})")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise SiteError(f"url must start with http:// or https:// (got: {url})")
    if not parsed.hostname:
        raise SiteError(f"url has no valid host (got: {url})")
    if any(ord(ch) < 0x20 for ch in url):
        raise SiteError(f"url has control characters (got: {url!r})")
    return url


def validate_name(name: Any) -> str:
    if not isinstance(name, str) or not name.strip():
        raise SiteError("name is empty; pass a single-token --name")
    name = name.strip()
    if any(ch.isspace() for ch in name):
        raise SiteError(f"name must be a single token (got: {name!r})")
    return name


def validate_permission(perm: Any) -> str:
    if perm not in ("safe", "full"):
        raise SiteError(
            f"permission must be 'safe' or 'full' (got: {perm!r})"
        )
    return perm


# ------------------------------------------------------------------ file I/O

def load_sites() -> list[dict]:
    """Read sites.json; missing file means empty list, corrupt file is an error."""
    path = paths.sites_path()
    if not path.exists():
        return []
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as e:
        raise SiteError(f"cannot read sites.json ({e.strerror or e})")
    if not raw.strip():
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        raise SiteError(f"sites.json is not valid JSON (line {e.lineno}: {e.msg})")
    if not isinstance(data, list):
        raise SiteError("sites.json must contain a JSON list of site objects")
    for i, entry in enumerate(data):
        if not isinstance(entry, dict):
            raise SiteError(f"sites.json entry {i} is not an object")
    return data


def save_sites(sites: list[dict]) -> None:
    """Write sites.json atomically (temp file + rename), creating dirs."""
    path = paths.sites_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".sites-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(sites, f, indent=2, ensure_ascii=False)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ------------------------------------------------------------------ actions

def find_site(sites: list[dict], ref: str) -> dict | None:
    """Match a reference (url or name), case-insensitively on the url."""
    ref_l = ref.strip().lower()
    for site in sites:
        if str(site.get("url", "")).lower() == ref_l or str(site.get("name", "")).lower() == ref_l:
            return site
    return None


def add_site(url: Any, name: Any, permission: Any, notes: str = "") -> dict:
    """Validate then append a site; rejects duplicates with a named reason."""
    sites = load_sites()
    url = validate_url(url)
    name = validate_name(name)
    permission = validate_permission(permission)
    notes = (notes or "").strip()

    url_l = url.lower()
    for existing in sites:
        if str(existing.get("url", "")).lower() == url_l:
            raise SiteError(
                f"duplicate url: {url} is already listed (as name '{existing.get('name')}')"
            )
    for existing in sites:
        if str(existing.get("name", "")).lower() == name.lower():
            raise SiteError(
                f"duplicate name: '{name}' is already used (url {existing.get('url')})"
            )

    entry = {
        "url": url,
        "name": name,
        "permission": permission,
        "notes": notes,
        "added_at": utc_now_iso(),
    }
    sites.append(entry)
    save_sites(sites)
    return entry


def remove_site(ref: str) -> dict:
    sites = load_sites()
    site = find_site(sites, ref)
    if site is None:
        raise SiteError(f"no site matches {ref!r} (match by url or name)")
    save_sites([s for s in sites if s is not site])
    return site


# ------------------------------------------------------------------ A14/A15: auth profiles
#
# Per-site auth profiles stored in sites.json. Two readable shapes (Scope 1,
# contracts/s15.md):
#   A14 flat:   site['auth'] = {login_url, user_field, pass_field,
#                               csrf_field?, user, pass}
#   A15 multi:  site['auth'] = {'profiles': {name: {same profile shape}}}
# Both stay readable everywhere (assess/bounty); the A14 flat shape is what
# `auth add` WITHOUT --profile still writes (profile name 'primary'), so
# A14 sites.json files and A14 CLI behaviour remain byte-compatible.
# Credentials live ONLY in sites.json (local file) — never in stdout/stderr,
# reports or audit rows (Scope 7); 'auth show' masks user + pass.

#: profile name used when `auth add` omits --profile (pinned, contracts/s15.md)
DEFAULT_PROFILE = "primary"


def _is_profiles_shape(auth: Any) -> bool:
    return isinstance(auth, dict) and isinstance(auth.get("profiles"), dict)


def _is_flat_shape(auth: Any) -> bool:
    return (
        isinstance(auth, dict)
        and not _is_profiles_shape(auth)
        and "login_url" in auth
    )


def profile_map(site: dict) -> dict[str, dict]:
    """Ordered ``{profile_name: profile}`` for BOTH storage shapes.

    A14 flat profile is exposed under ``DEFAULT_PROFILE``; the A15 shape
    keeps its registration order (insertion order = registration order,
    which is the deterministic A/B order for the IDOR family). Empty dict
    when the site has no auth block (or it is malformed). Never raises.
    """
    auth = site.get("auth") if isinstance(site, dict) else None
    if _is_profiles_shape(auth):
        return {
            str(name): dict(prof)
            for name, prof in auth["profiles"].items()
            if isinstance(prof, dict)
        }
    if _is_flat_shape(auth):
        return {DEFAULT_PROFILE: dict(auth)}
    return {}


def _store_profile(site: dict, name: str, profile: dict, explicit: bool) -> None:
    """Attach ``profile`` under ``name`` in the right storage shape.

    First profile on a site, added without --profile -> the A14 flat shape
    (byte-compatible A14 sites.json). Everything else -> the profiles dict.
    A pre-existing flat profile is lifted into the profiles dict together
    with the new one (the flat profile keeps the name ``primary``).
    """
    if not site.get("auth"):
        if explicit or name != DEFAULT_PROFILE:
            site["auth"] = {"profiles": {name: profile}}
        else:
            site["auth"] = profile
        return
    if _is_profiles_shape(site["auth"]):
        site["auth"]["profiles"][name] = profile
        return
    site["auth"] = {
        "profiles": {DEFAULT_PROFILE: dict(site["auth"]), name: profile}
    }


def _build_profile(login_url: str, user_field: str, pass_field: str,
                   csrf_field: str | None, user: str, password: str) -> dict:
    """The pinned profile shape (csrf_field only when declared)."""
    profile: dict[str, str] = {
        "login_url": str(login_url).strip(),
        "user_field": str(user_field).strip(),
        "pass_field": str(pass_field).strip(),
    }
    if csrf_field is not None and str(csrf_field).strip():
        profile["csrf_field"] = str(csrf_field).strip()
    profile["user"] = str(user).strip()
    profile["pass"] = str(password)
    return profile


def auth_add(url: Any, name: Any, login_url: Any, user_field: Any,
             pass_field: Any, csrf_field: Any, user: Any, password: Any,
             profile: Any = None) -> dict:
    """Attach an auth profile to an EXISTING registered site.

    A14: unregistered site -> 'no site' (exit 1); an existing profile under
    the same name -> 'duplicate' (exit 1); ``profile`` omitted -> the A14
    single-profile semantics with the pinned name ``primary``. A15 (Scope 1):
    ``--profile <name>`` adds a NAMED profile; a site may carry several, in
    registration order (the A/B order the IDOR family relies on). Returns
    the site entry (now carrying ``auth``). Never raises but SiteError.
    """
    sites = load_sites()
    site = find_site(sites, str(url or "")) or find_site(sites, str(name or ""))
    if site is None:
        raise SiteError(
            f"no site registered for {url} (or name {name!r}); add it first: "
            "cve-hunter sites add <url> --name <n> --permission safe|full"
        )
    profile_name = (
        str(profile).strip() if profile is not None and str(profile).strip()
        else DEFAULT_PROFILE
    )
    existing = profile_map(site)
    if profile_name in existing:
        raise SiteError(
            f"duplicate profile '{profile_name}' on site '{site.get('name')}' "
            f"(detach it first: cve-hunter auth remove {site.get('name')} "
            f"--profile {profile_name})"
        )
    for label, val in (
        ("login_url", login_url),
        ("user_field", user_field),
        ("pass_field", pass_field),
        ("user", user),
        ("pass", password),
    ):
        if val is None or not str(val).strip():
            raise SiteError(f"auth {label} is empty; pass a non-empty value")
    _store_profile(
        site, profile_name,
        _build_profile(
            str(login_url), str(user_field), str(pass_field),
            csrf_field if csrf_field is not None else "",
            str(user), str(password),
        ),
        explicit=(profile is not None and bool(str(profile).strip())),
    )
    save_sites(sites)
    return site


def auth_show(ref: str, profile: str | None = None) -> tuple[dict, list[tuple[str, dict]]]:
    """The site + its auth profile(s), ordered by registration.

    ``profile`` omitted -> ALL profiles (A14 single-profile sites yield the
    one-profile list; a site with none -> 'no profile', exit 1).
    ``profile`` given -> that one profile (unknown name -> 'no profile',
    exit 1). Unregistered site -> 'no site' (exit 1).
    """
    sites = load_sites()
    site = find_site(sites, str(ref or ""))
    if site is None:
        raise SiteError(f"no site matches {ref!r} (match by url or name)")
    profiles = profile_map(site)
    if not profiles:
        raise SiteError(
            f"no profile on site '{site.get('name')}' "
            "(add one: cve-hunter auth add <url> --name <n> ...)"
        )
    if profile is not None:
        pname = str(profile).strip()
        if pname not in profiles:
            raise SiteError(
                f"no profile '{pname}' on site '{site.get('name')}'"
            )
        profiles = {pname: profiles[pname]}
    return site, list(profiles.items())


def auth_remove(ref: str, profile: str | None = None) -> dict:
    """Detach one profile (``--profile <name>``) or ALL profiles (A14).

    Unregistered site -> 'no site' (exit 1); no profile / unknown profile
    name -> 'no profile' (exit 1). Detaching the last profile clears the
    site's ``auth`` block entirely, so a repeat -> 'no profile' (A14).
    """
    sites = load_sites()
    site = find_site(sites, str(ref or ""))
    if site is None:
        raise SiteError(f"no site matches {ref!r} (match by url or name)")
    profiles = profile_map(site)
    if not profiles:
        raise SiteError(f"no profile on site '{site.get('name')}'")
    if profile is None or not str(profile).strip():
        del site["auth"]
    else:
        pname = str(profile).strip()
        if pname not in profiles:
            raise SiteError(f"no profile '{pname}' on site '{site.get('name')}'")
        remaining = {k: v for k, v in profiles.items() if k != pname}
        if remaining:
            site["auth"] = {"profiles": remaining}
        else:
            del site["auth"]
    save_sites(sites)
    return site
