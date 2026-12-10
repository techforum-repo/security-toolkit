"""What a target string means: which scanner, where to connect, what name to send.

    www.example.com                      TLS, port 443
    api.example.com:8443                 TLS, port 8443
    [2001:db8::1]:443                    TLS over IPv6
    https://www.example.com/path         TLS, port from the URL
    www.example.com@203.0.113.10         TLS to that IP, SNI www.example.com (origin behind a CDN)
    smtp://mail.example.com              STARTTLS on 25; also submission, imap, pop3, ldap, ftp, xmpp, postgres, mysql
    smtps://mail.example.com             TLS from the start on 465; also imaps, pop3s, ldaps
    oidc:https://accounts.example.com    OpenID Connect discovery, then its JWKS
    jwks:https://example.com/jwks.json   a JWKS document directly
    dns:example.com                      DNSSEC keys for the zone that contains this name
    ssh://git.example.com[:22]           an SSH server's algorithm offer (no login)
    ssh-local:                           this machine's SSH keys and configs (~/.ssh and /etc/ssh)
    ssh-local:/path/to/dir               keys and config files in one directory
    files:/path                          certificates, keys, keystores and PGP keys in a file or folder
    truststores:                         this machine's OS, Java, Python and Firefox/NSS trust stores
    gpg: / gpg:/homedir                  the GnuPG keyring
    k8s: / k8s:context                   TLS secrets, mesh CAs and cert-manager certificates (kubectl)
    image:nginx:1.27                     files and the OpenSSL version inside a container image (docker)
    code:/path/to/repo                   source code, dependencies and configs in a repository
    aws: / aws:eu-west-1,us-east-1 / aws:all   KMS, ACM, ELB, CloudFront, Secrets Manager (aws CLI login)
    azure: / azure:SUBSCRIPTION          Key Vault, Application Gateway (az CLI login)
    gcp: / gcp:PROJECT                   Cloud KMS, certificates, SSL policies, Secret Manager (gcloud login)
    pkcs11:/usr/lib/softhsm/libsofthsm2.so   public objects on HSM tokens (pkcs11-tool, no login)
    signing:/path / signing:             signed artifacts and signing keys; without a path, package repository keys
    saml:https://idp.example.com/metadata    SAML signing and encryption certificates
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

# scheme -> (default port, s_client -starttls protocol or None)
SCHEMES = {
    "https": (443, None), "tls": (443, None),
    "smtp": (25, "smtp"), "submission": (587, "smtp"), "smtps": (465, None),
    "imap": (143, "imap"), "imaps": (993, None),
    "pop3": (110, "pop3"), "pop3s": (995, None),
    "ldap": (389, "ldap"), "ldaps": (636, None),
    "ftp": (21, "ftp"), "xmpp": (5222, "xmpp"),
    "postgres": (5432, "postgres"), "postgresql": (5432, "postgres"), "mysql": (3306, "mysql"),
}
IP_RE = re.compile(r"^(\d{1,3}(\.\d{1,3}){3}|[0-9a-fA-F:]*:[0-9a-fA-F:.]*)$")


@dataclass
class Target:
    raw: str
    kind: str                       # tls | oidc | jwks | dns
    host: str = ""                  # where to connect (or the DNS name)
    port: int = 0
    servername: str | None = None   # SNI
    starttls: str | None = None
    service: str = "https"          # scheme name, for the report
    url: str = ""                   # oidc / jwks

    @property
    def label(self) -> str:
        if self.kind in ("oidc", "jwks"):
            return f"{self.kind}:{self.url}"
        if self.kind == "dns":
            return f"dns:{self.host}"
        if self.kind == "ssh-local":
            return f"ssh-local:{self.host or '~/.ssh'}"
        if self.kind in CLOUD_KINDS + ("signing", "saml"):
            return f"{self.kind}:{self.host}"
        if self.kind == "code":
            return f"code:{self.host}"
        if self.kind in INVENTORY_KINDS:
            return f"{self.kind}:{self.host}"
        if self.kind == "ssh":
            return f"ssh://{'[' + self.host + ']' if ':' in self.host else self.host}:{self.port}"
        h = f"[{self.host}]" if ":" in self.host else self.host
        prefix = "" if self.service == "https" else f"{self.service}://"
        if self.servername and self.servername != self.host:
            return f"{prefix}{self.servername}@{h}:{self.port}"
        return f"{prefix}{h}:{self.port}"

    @property
    def via_ip(self) -> bool:
        """Connected to an address other than the name it presents (origin behind a CDN)."""
        return bool(self.servername) and self.servername != self.host


def _split_host_port(hp: str, default: int) -> tuple[str, int]:
    if hp.startswith("["):                                   # [2001:db8::1]:443
        host, _, rest = hp[1:].partition("]")
        return host, int(rest.lstrip(":") or default)
    if hp.count(":") == 1:
        host, port = hp.split(":")
        return host, int(port)
    return hp, default                                       # name, or bare IPv6


INVENTORY_KINDS = ("files", "truststores", "gpg", "k8s", "image")
CLOUD_KINDS = ("aws", "azure", "gcp", "pkcs11")


def parse(text: str, servername: str | None = None) -> Target:
    t = text.strip()
    low = t.lower()
    for kind in ("oidc", "jwks"):
        if low.startswith(kind + ":"):
            url = t[len(kind) + 1:]
            if not url.startswith(("https://", "http://")):
                url = "https://" + url
            return Target(t, kind, host=urlsplit(url).hostname or "", url=url, service=kind)
    if low.startswith("dns:"):
        return Target(t, "dns", host=t[4:].strip().rstrip("."), service="dns")
    for kind in CLOUD_KINDS + ("signing",):
        if low.startswith(kind + ":"):
            rest = t[len(kind) + 1:].strip()
            if kind == "pkcs11" and not rest:
                raise ValueError("pkcs11: needs the module path, e.g. pkcs11:/usr/lib/softhsm/libsofthsm2.so")
            return Target(t, kind, host=rest, service=kind)
    if low.startswith("saml:"):
        rest = t[5:].strip()
        if not rest.startswith(("https://", "http://")):
            raise ValueError("saml: needs the metadata URL, e.g. saml:https://idp.example.com/metadata")
        return Target(t, "saml", host=rest, service="saml", url=rest)
    if low.startswith("code:"):
        rest = t[5:].strip()
        if not rest:
            raise ValueError("code: needs a folder, e.g. code:~/projects/my-app or code:.")
        return Target(t, "code", host=rest, service="code")
    for kind in INVENTORY_KINDS:
        if low.startswith(kind + ":"):
            rest = t[len(kind) + 1:].strip()
            if kind in ("files", "image") and not rest:
                raise ValueError(f"{kind}: needs a {'path' if kind == 'files' else 'image name'}, e.g. "
                                 f"{'files:/etc/ssl' if kind == 'files' else 'image:nginx:1.27'}")
            return Target(t, kind, host=rest, service=kind)
    if low.startswith("ssh-local:"):
        return Target(t, "ssh-local", host=t[len("ssh-local:"):].strip(), service="ssh-local")
    if low.startswith("ssh://"):
        host, port = _split_host_port(t[6:].split("/", 1)[0], 22)
        return Target(t, "ssh", host=host, port=port, service="ssh")

    scheme = "https"
    if "://" in t:
        scheme, _, rest = t.partition("://")
        scheme = scheme.lower()
        if scheme not in SCHEMES:
            raise ValueError(f"unknown scheme {scheme}:// (known: {', '.join(sorted(SCHEMES))})")
        t = rest.split("/", 1)[0]
    port, starttls = SCHEMES[scheme]

    sni = None
    if "@" in t:                                             # name@address[:port]
        sni, _, t = t.partition("@")
    host, port = _split_host_port(t, port)
    if not host:
        raise ValueError(f"no host in {text!r}")
    if sni is None:
        sni = servername or (None if IP_RE.match(host) else host)
    return Target(text.strip(), "tls", host=host, port=port, servername=sni, starttls=starttls,
                  service="https" if scheme == "tls" else scheme)
