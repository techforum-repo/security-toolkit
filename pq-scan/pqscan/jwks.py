"""Token signing keys: OpenID Connect discovery and JWKS documents (EP-005, EP-007, EP-010).

Fetches over HTTPS (plain HTTP only for localhost, for the lab). Reads public keys only.
"""
from __future__ import annotations

import base64
import json
import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit

from . import __version__
from .classify import CLASSICAL, PQ, UNKNOWN

MAX_BYTES = 1_000_000
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


def allowed_url(url: str) -> bool:
    """https anywhere; plain http only to this machine (the test lab)."""
    u = urlsplit(url)
    return u.scheme == "https" or (u.scheme == "http" and u.hostname in LOCAL_HOSTS)


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to https://, or to the lab's plain http on this machine from a request that was
    already there: a remote server must not point us at a local service (or downgrade us to http)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u = urlsplit(newurl)
        was_local, to_local = urlsplit(req.full_url).hostname in LOCAL_HOSTS, u.hostname in LOCAL_HOSTS
        why = ("a remote server pointed at this machine" if to_local and not was_local else
               "only https:// is followed" if u.scheme != "https" and not (u.scheme == "http" and to_local) else "")
        if why:
            if fp:
                fp.close()                                        # else the refused response leaks its socket
            raise urllib.error.URLError(f"refused redirect to {newurl} ({why})")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def urlopen(req, timeout: float):
    """urllib.request.urlopen with certificate checks and safe redirects."""
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context()),
                                         _SafeRedirect)
    return opener.open(req, timeout=timeout)


@dataclass
class Jwk:
    kid: str = ""
    kty: str = ""
    alg: str = ""
    use: str = ""
    label: str = ""              # "RSA 2048", "ECDSA P-256", "Ed25519", "ML-DSA-65", "symmetric"
    bits: int | None = None
    category: str = UNKNOWN


@dataclass
class JwksScan:
    target: str
    url: str
    kind: str = "jwks"
    issuer: str | None = None
    jwks_uri: str | None = None
    token_algs: list[str] = field(default_factory=list)     # id_token_signing_alg_values_supported
    keys: list[Jwk] = field(default_factory=list)
    error: str | None = None
    error_detail: str | None = None
    scanned_at: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


class FetchError(Exception):
    def __init__(self, kind: str, detail: str):
        super().__init__(detail)
        self.kind, self.detail = kind, detail


def fetch_json(url: str, timeout: float) -> dict:
    u = urlsplit(url)
    if not allowed_url(url):
        raise FetchError("unexpected", f"only https:// URLs are fetched ({url})")
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": f"pq-scan/{__version__}"})
    try:
        with urlopen(req, timeout=timeout) as r:
            body = r.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as e:
        raise FetchError("unexpected", f"HTTP {e.code} from {url}")
    except urllib.error.URLError as e:
        reason = e.reason
        if isinstance(reason, socket.gaierror):
            raise FetchError("dns", f"{u.hostname}: {reason}")
        if isinstance(reason, (socket.timeout, TimeoutError)):
            raise FetchError("timeout", f"{url}: timed out")
        raise FetchError("connect", f"{url}: {reason}")
    except (socket.timeout, TimeoutError):
        raise FetchError("timeout", f"{url}: timed out")
    if len(body) > MAX_BYTES:
        raise FetchError("unexpected", f"{url}: response over {MAX_BYTES} bytes")
    try:
        doc = json.loads(body)
    except ValueError:
        raise FetchError("unexpected", f"{url}: not JSON")
    if not isinstance(doc, dict):
        raise FetchError("unexpected", f"{url}: not a JSON object")
    return doc


def _b64len_bits(v: str) -> int | None:
    try:
        raw = base64.urlsafe_b64decode(v + "=" * (-len(v) % 4))
    except (ValueError, TypeError):
        return None
    raw = raw.lstrip(b"\x00")
    return (len(raw) - 1) * 8 + raw[0].bit_length() if raw else None


def describe(k: dict) -> Jwk:
    kty, alg, crv = str(k.get("kty", "")), str(k.get("alg", "")), str(k.get("crv", ""))
    j = Jwk(kid=str(k.get("kid", "")), kty=kty, alg=alg, use=str(k.get("use", "")))
    if kty == "RSA":
        j.bits = _b64len_bits(str(k.get("n", "")))
        j.label, j.category = f"RSA {j.bits or ''}".strip(), CLASSICAL
    elif kty == "EC":
        j.label, j.category = f"ECDSA {crv}".strip(), CLASSICAL
    elif kty == "OKP":
        j.label, j.category = crv or "OKP", CLASSICAL
    elif kty == "AKP" or alg.upper().startswith(("ML-DSA", "SLH-DSA")):   # draft JOSE PQ key type
        j.label, j.category = alg or "AKP", PQ
    elif kty == "oct":
        j.label, j.category = "symmetric", UNKNOWN
    else:
        j.label = kty or "unknown"
    return j


def scan(t, timeout: float = 15.0) -> JwksScan:
    """t is a targets.Target of kind oidc or jwks."""
    res = JwksScan(target=t.label, url=t.url, kind=t.kind,
                   scanned_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    try:
        jwks_url = t.url
        if t.kind == "oidc":
            disc = t.url if t.url.rstrip("/").endswith("/.well-known/openid-configuration") \
                else t.url.rstrip("/") + "/.well-known/openid-configuration"
            meta = fetch_json(disc, timeout)
            res.issuer = meta.get("issuer")
            res.token_algs = [str(a) for a in meta.get("id_token_signing_alg_values_supported") or []]
            jwks_url = meta.get("jwks_uri")
            if not jwks_url:
                raise FetchError("unexpected", f"{disc}: no jwks_uri")
        res.jwks_uri = jwks_url
        doc = fetch_json(jwks_url, timeout)
        keys = doc.get("keys")
        if not isinstance(keys, list):
            raise FetchError("unexpected", f"{jwks_url}: no keys array")
        res.keys = [describe(k) for k in keys if isinstance(k, dict)]
    except FetchError as e:
        res.error, res.error_detail = e.kind, e.detail
    return res
