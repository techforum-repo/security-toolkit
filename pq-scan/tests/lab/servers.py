"""Lab helper servers that OpenSSL's s_server can't play: SMTP with STARTTLS, a fake DNS
server with DNSSEC records, and an HTTP server for OIDC/JWKS. Run inside the lab container:

    python3 servers.py smtp PORT CERT KEY [classical]
    python3 servers.py dns PORT
    python3 servers.py http PORT DIR
"""
import socket
import ssl
import os
import struct
import sys
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer


# ---------------------------------------------------------------- SMTP + STARTTLS

def smtp(port: int, cert: str, key: str, classical: bool) -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    if classical:
        ctx.set_ecdh_curve("prime256v1")          # one classical group only: no ML-KEM

    def handle(conn):
        f = conn.makefile("rwb", buffering=0)
        f.write(b"220 lab ESMTP\r\n")
        try:
            for line in f:
                cmd = line.strip().upper()
                if cmd.startswith((b"EHLO", b"HELO")):
                    f.write(b"250-lab\r\n250 STARTTLS\r\n")
                elif cmd == b"STARTTLS":
                    f.write(b"220 ready\r\n")
                    tls = ctx.wrap_socket(conn, server_side=True)
                    tls.makefile("rb").read()         # until the client closes
                    return
                elif cmd == b"QUIT":
                    f.write(b"221 bye\r\n")
                    return
                else:
                    f.write(b"250 ok\r\n")
        except (OSError, ssl.SSLError):
            pass
        finally:
            conn.close()

    srv = socket.create_server(("127.0.0.1", port))
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


# ---------------------------------------------------------------- DNS

# zone -> list of (type, rdata). DNSKEY rdata: flags, protocol 3, algorithm, key bytes.
def dnskey(flags, alg):
    return 48, struct.pack(">HBB", flags, 3, alg) + b"\x01" * 32


ZONES = {
    "legacy.test": [dnskey(257, 5), dnskey(256, 13)],                                   # RSASHA1 + no DS
    "signed.test": [dnskey(257, 13), dnskey(256, 13), (43, struct.pack(">HBB", 1, 13, 2) + b"\x02" * 32)],
    "unsigned.test": [],
}


def dns(port: int) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    while True:
        q, addr = s.recvfrom(4096)
        qid = q[:2]
        i, labels = 12, []
        while q[i]:
            labels.append(q[i + 1:i + 1 + q[i]].decode())
            i += 1 + q[i]
        qtype = struct.unpack(">H", q[i + 1:i + 3])[0]
        question = q[12:i + 5]
        name = ".".join(labels).lower()
        zone = next((z for z in ZONES if name == z or name.endswith("." + z)), None)
        if zone is None:
            s.sendto(qid + struct.pack(">HHHHH", 0x8183, 1, 0, 0, 0) + question, addr)   # NXDOMAIN
            continue
        if qtype == 6:                                                                  # SOA at the apex
            soa = (b"\x00" * 20)
            owner = b"".join(bytes([len(p)]) + p.encode() for p in zone.split(".")) + b"\x00"
            rr = owner + struct.pack(">HHIH", 6, 1, 300, len(soa)) + soa
            sec = (1, 0) if name == zone else (0, 1)
            s.sendto(qid + struct.pack(">HHHHH", 0x8180, 1, sec[0], sec[1], 0) + question + rr, addr)
            continue
        answers = [(t, rd) for t, rd in ZONES[zone] if t == qtype and name == zone]
        body = b"".join(b"\xc0\x0c" + struct.pack(">HHIH", t, 1, 300, len(rd)) + rd for t, rd in answers)
        s.sendto(qid + struct.pack(">HHHHH", 0x8180, 1, len(answers), 0, 0) + question + body, addr)


# ---------------------------------------------------------------- HTTP (OIDC / JWKS)

def http(port: int, directory: str) -> None:
    handler = partial(SimpleHTTPRequestHandler, directory=directory)
    handler.log_message = lambda *a: None
    ThreadingHTTPServer(("127.0.0.1", port), handler).serve_forever()


def old_ssh(port: int) -> None:
    """An SSH server from before 2024: banner and KEXINIT only. OpenSSH 10 always sends the
    strict-kex marker, so a real sshd can't show the Terrapin case."""
    import socketserver

    def name_list(*names):
        b = ",".join(names).encode()
        return struct.pack(">I", len(b)) + b

    payload = (bytes([20]) + os.urandom(16)
               + name_list("curve25519-sha256", "diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1")
               + name_list("rsa-sha2-512", "ssh-rsa", "ssh-dss")
               + name_list("chacha20-poly1305@openssh.com", "aes128-ctr", "aes128-cbc") * 2
               + name_list("hmac-sha2-256", "hmac-md5") * 2 + name_list("none") * 2
               + name_list() * 2 + b"\x00" + b"\x00\x00\x00\x00")
    pad = 8 - (len(payload) + 5) % 8 + 8
    packet = struct.pack(">IB", len(payload) + pad + 1, pad) + payload + b"\x00" * pad

    class H(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.sendall(b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n")
            self.request.recv(256)
            self.request.sendall(packet)
            self.request.recv(256)

    socketserver.ThreadingTCPServer.allow_reuse_address = True
    socketserver.ThreadingTCPServer(("127.0.0.1", port), H).serve_forever()


if __name__ == "__main__":
    kind, port = sys.argv[1], int(sys.argv[2])
    if kind == "smtp":
        smtp(port, sys.argv[3], sys.argv[4], len(sys.argv) > 5 and sys.argv[5] == "classical")
    elif kind == "dns":
        dns(port)
    elif kind == "http":
        http(port, sys.argv[3])
    elif kind == "oldssh":
        old_ssh(port)
