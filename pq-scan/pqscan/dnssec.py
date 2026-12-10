"""DNSSEC keys for the zone that contains a name (EP-006, EP-008, EP-009).

A minimal DNS client (standard library only): asks the system resolver, or --resolver, for
the zone's SOA, then its DNSKEY and DS records, and reports their algorithms.
"""
from __future__ import annotations

import os
import random
import socket
import struct
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

T_SOA, T_DS, T_DNSKEY = 6, 43, 48
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}

# IANA DNSSEC algorithm numbers
ALGORITHMS = {
    1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1",
    8: "RSASHA256", 10: "RSASHA512", 12: "ECC-GOST", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384",
    15: "ED25519", 16: "ED448", 17: "SM2SM3", 23: "ECC-GOST12",
}
DEPRECATED = {1, 3, 5, 6, 7, 12}          # RFC 8624 and its update: MUST NOT / NOT RECOMMENDED for signing


@dataclass
class DnsKey:
    flags: int
    role: str                   # KSK | ZSK
    algorithm: int
    alg_name: str


@dataclass
class DnsScan:
    target: str
    name: str
    kind: str = "dns"
    zone: str | None = None
    resolver: str = ""
    keys: list[DnsKey] = field(default_factory=list)
    ds_algorithms: list[int] = field(default_factory=list)
    error: str | None = None
    error_detail: str | None = None
    scanned_at: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


STUBS = ("127.0.0.53", "127.0.0.54")     # systemd-resolved: often can't answer DNSSEC queries


def _nameservers(path: str) -> list[str]:
    try:
        with open(path, encoding="utf-8") as f:
            return [p[1] for p in (ln.split() for ln in f) if len(p) >= 2 and p[0] == "nameserver"]
    except OSError:
        return []


def system_resolver() -> str | None:
    """The first configured resolver. Behind systemd-resolved's stub, its upstream server instead:
    still the resolver this machine is configured to use, just without the stub in between."""
    ns = _nameservers("/etc/resolv.conf")
    if ns and ns[0] in STUBS:
        upstream = _nameservers("/run/systemd/resolve/resolv.conf")
        if upstream:
            return upstream[0]
    return ns[0] if ns else None


def build_query(name: str, qtype: int, qid: int) -> bytes:
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 1)              # RD, one question, one OPT
    for label in name.strip(".").split("."):
        if label:
            q += bytes([len(label)]) + label.encode("idna")
    q += b"\x00" + struct.pack(">HH", qtype, 1)
    q += b"\x00" + struct.pack(">HHIH", 41, 4096, 0x00008000, 0)      # EDNS0, DO bit
    return q


def _skip_name(msg: bytes, i: int) -> int:
    while True:
        n = msg[i]
        if n == 0:
            return i + 1
        if n & 0xC0 == 0xC0:                                          # compression pointer
            return i + 2
        i += 1 + n


def _read_name(msg: bytes, i: int, depth: int = 0) -> str:
    labels = []
    while depth < 20:
        n = msg[i]
        if n == 0:
            break
        if n & 0xC0 == 0xC0:
            return ".".join(labels + [_read_name(msg, ((n & 0x3F) << 8) | msg[i + 1], depth + 1)]).strip(".")
        labels.append(msg[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    return ".".join(labels)


def parse_response(msg: bytes) -> tuple[int, bool, list[tuple[str, int, bytes]], list[tuple[str, int, bytes]]]:
    """-> (rcode, truncated, answers, authority) with records as (owner, type, rdata)."""
    _, flags, qd, an, ns, _ = struct.unpack(">HHHHHH", msg[:12])
    i = 12
    for _ in range(qd):
        i = _skip_name(msg, i) + 4
    sections = []
    for count in (an, ns):
        recs = []
        for _ in range(count):
            owner = _read_name(msg, i)
            i = _skip_name(msg, i)
            rtype, _, _, rdlen = struct.unpack(">HHIH", msg[i:i + 10])
            i += 10
            recs.append((owner, rtype, msg[i:i + rdlen]))
            i += rdlen
        sections.append(recs)
    return flags & 0x000F, bool(flags & 0x0200), sections[0], sections[1]


def split_server(server: str) -> tuple[str, int]:
    """'192.0.2.1', '192.0.2.1:5353', '2001:db8::1' or '[2001:db8::1]:5353'."""
    if server.startswith("["):
        host, _, rest = server[1:].partition("]")
        return host, int(rest.lstrip(":") or 53)
    if server.count(":") == 1:
        host, port = server.split(":")
        return host, int(port)
    return server, 53


def query(name: str, qtype: int, server: str, timeout: float):
    qid = random.randint(0, 0xFFFF)
    q = build_query(name, qtype, qid)
    host, port = split_server(server)
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(q, (host, port))
        msg = s.recv(65535)
    rcode, tc, an, ns = parse_response(msg)
    if tc:                                                            # too big for UDP: retry over TCP
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(struct.pack(">H", len(q)) + q)
            ln = struct.unpack(">H", _recv_exact(s, 2))[0]
            rcode, _, an, ns = parse_response(_recv_exact(s, ln))
    return rcode, an, ns


def _recv_exact(s, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise OSError("connection closed")
        buf += chunk
    return buf


def scan(t, resolver: str | None = None, timeout: float = 5.0) -> DnsScan:
    """t is a targets.Target of kind dns."""
    name = t.host.strip(".").lower()
    res = DnsScan(target=t.label, name=name, scanned_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    server = resolver or os.environ.get("PQSCAN_RESOLVER") or system_resolver()
    if not server:
        res.error, res.error_detail = "connect", "no DNS resolver found (use --resolver)"
        return res
    res.resolver = server
    try:
        rcode, an, ns = query(name, T_SOA, server, timeout)
        if rcode == 3:
            res.error, res.error_detail = "dns", f"{name}: NXDOMAIN"
            return res
        if rcode != 0:
            res.error, res.error_detail = "unexpected", f"{name}: {RCODES.get(rcode, rcode)} from {server}"
            return res
        soa = [o for o, ty, _ in an + ns if ty == T_SOA]
        res.zone = (soa[0] if soa else name).strip(".").lower() or "."
        rcode, an, _ = query(res.zone, T_DNSKEY, server, timeout)
        if rcode != 0:
            res.error = "unexpected"
            res.error_detail = (f"{res.zone} DNSKEY: {RCODES.get(rcode, rcode)} from {server}. "
                                "The resolver may not support DNSSEC queries; try --resolver.")
            return res
        for owner, ty, rd in an:
            if ty == T_DNSKEY and len(rd) >= 4:
                flags, _, alg = struct.unpack(">HBB", rd[:4])
                res.keys.append(DnsKey(flags, "KSK" if flags & 1 else "ZSK", alg, ALGORITHMS.get(alg, f"alg {alg}")))
        rcode, an, _ = query(res.zone, T_DS, server, timeout)
        if rcode != 0:
            res.error, res.error_detail = "unexpected", f"{res.zone} DS: {RCODES.get(rcode, rcode)} from {server}"
            return res
        res.ds_algorithms = sorted({rd[2] for _, ty, rd in an if ty == T_DS and len(rd) >= 4})
    except (socket.timeout, TimeoutError):
        res.error, res.error_detail = "timeout", f"resolver {server} did not answer"
    except OSError as e:
        res.error, res.error_detail = "connect", f"resolver {server}: {e}"
    except (struct.error, IndexError, UnicodeError) as e:
        res.error, res.error_detail = "unexpected", f"bad DNS response: {e}"
    return res
