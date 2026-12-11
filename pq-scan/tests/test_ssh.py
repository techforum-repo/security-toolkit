"""Phase 3: SSH key parsing, KEXINIT reading, and the rules for servers and local keys."""
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import unittest

from pqscan import ssh, targets
from pqscan.evaluate import evaluate_ssh, evaluate_ssh_local


def name_list(*names):
    b = ",".join(names).encode()
    return struct.pack(">I", len(b)) + b


def kexinit_packet(kex, hostkeys, ciphers, macs):
    payload = (bytes([20]) + b"c" * 16 + name_list(*kex) + name_list(*hostkeys) + name_list(*ciphers) * 2
               + name_list(*macs) * 2 + name_list("none") * 2 + name_list() * 2 + b"\x00" * 5)
    pad = 8 - (len(payload) + 5) % 8 + 8
    return struct.pack(">IB", len(payload) + pad + 1, pad) + payload + b"\x00" * pad


def serve_once(data: bytes) -> int:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def run():
        c, _ = srv.accept()
        c.sendall(data)
        c.recv(100)
        c.close()
        srv.close()
    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1]


class Targets(unittest.TestCase):
    def test_forms(self):
        t = targets.parse("ssh://git.example.com")
        self.assertEqual((t.kind, t.host, t.port, t.label), ("ssh", "git.example.com", 22, "ssh://git.example.com:22"))
        self.assertEqual(targets.parse("ssh://[2001:db8::1]:2222").label, "ssh://[2001:db8::1]:2222")
        t = targets.parse("ssh-local:")
        self.assertEqual((t.kind, t.host, t.label), ("ssh-local", "", "ssh-local:~/.ssh"))


class Server(unittest.TestCase):
    def test_kexinit_and_rules(self):
        pkt = kexinit_packet(["curve25519-sha256", "diffie-hellman-group1-sha1", "ext-info-s"],
                             ["rsa-sha2-512", "ssh-rsa"], ["chacha20-poly1305@openssh.com", "aes256-cbc"], ["hmac-md5"])
        port = serve_once(b"SSH-2.0-OpenSSH_8.2p1\r\n" + pkt)
        scan = ssh.scan_server(targets.parse(f"ssh://127.0.0.1:{port}"), timeout=5)
        self.assertIsNone(scan.error)
        self.assertEqual(scan.kex[0], "curve25519-sha256")
        self.assertEqual(scan.ciphers, ["chacha20-poly1305@openssh.com", "aes256-cbc"])
        ids = {f.rule.id for f in evaluate_ssh(scan).findings}
        self.assertTrue({"SSH-001", "SSH-002", "SSH-005", "SSH-009"} <= ids, ids)
        self.assertNotIn("SSH-008", ids)

    def test_modern_server(self):
        pkt = kexinit_packet(["mlkem768x25519-sha256", "curve25519-sha256", "kex-strict-s-v00@openssh.com"],
                             ["ssh-ed25519"], ["chacha20-poly1305@openssh.com"], ["hmac-sha2-256-etm@openssh.com"])
        port = serve_once(b"SSH-2.0-OpenSSH_10.0\r\n" + pkt)
        ev = evaluate_ssh(ssh.scan_server(targets.parse(f"ssh://127.0.0.1:{port}"), timeout=5))
        self.assertEqual({f.rule.id for f in ev.findings}, {"SSH-008", "SSH-003"})
        self.assertTrue(ev.verdict.kex_safe)

    def test_not_ssh(self):
        port = serve_once(b"HTTP/1.0 400 Bad Request\r\n\r\n")
        self.assertIn(ssh.scan_server(targets.parse(f"ssh://127.0.0.1:{port}"), timeout=3).error,
                      ("connect", "unexpected"))


@unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen")
class LocalKeys(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        gen = lambda *a: subprocess.run(["ssh-keygen", "-q", *a], check=True, stdin=subprocess.DEVNULL)
        gen("-t", "rsa", "-b", "2048", "-N", "", "-f", os.path.join(self.d, "id_rsa"))
        gen("-t", "ed25519", "-N", "secret phrase", "-f", os.path.join(self.d, "id_ed25519"))

    def tearDown(self):
        shutil.rmtree(self.d)

    def test_keys(self):
        scan = ssh.scan_local(targets.parse("ssh-local:" + self.d))
        by = {os.path.basename(k.source): k for k in scan.keys}
        self.assertEqual((by["id_rsa"].label, by["id_rsa"].encrypted), ("RSA 2048", False))
        self.assertEqual((by["id_ed25519"].label, by["id_ed25519"].encrypted), ("Ed25519", True))
        ids = {f.rule.id for f in evaluate_ssh_local(scan).findings}
        self.assertTrue({"SSH-007", "SSH-010"} <= ids, ids)

    def test_config(self):
        with open(os.path.join(self.d, "config"), "w") as f:
            f.write("Host *\n  KexAlgorithms=curve25519-sha256\n  MACs +hmac-md5\n  HostKeyAlgorithms +ssh-rsa\n")
        ev = evaluate_ssh_local(ssh.scan_local(targets.parse("ssh-local:" + self.d)))
        details = " ".join(f.detail for f in ev.findings)
        self.assertTrue({"SSH-004", "SSH-005", "SSH-006"} <= {f.rule.id for f in ev.findings})
        self.assertIn("config:2", details)
        self.assertNotIn("PRIVATE", details)

    def test_config_that_runs_commands_is_not_given_to_ssh(self):
        marker = os.path.join(self.d, "ran")
        with open(os.path.join(self.d, "config"), "w") as f:
            f.write(f'Match exec "touch {marker}"\n  KexAlgorithms curve25519-sha256\n')
        scan = ssh.scan_local(targets.parse("ssh-local:" + self.d))
        self.assertFalse(os.path.exists(marker), "ssh -G ran Match exec from a scanned config")
        self.assertIn("kexalgorithms", [s.key for s in scan.settings])                    # still read as text
        # too large to check is not checked: it must not reach ssh either
        with open(os.path.join(self.d, "config"), "w") as f:
            f.write("#" * (ssh.MAX_FILE + 10) + f'\nMatch exec "touch {marker}"\n')
        ssh.scan_local(targets.parse("ssh-local:" + self.d))
        self.assertFalse(os.path.exists(marker), "ssh -G ran Match exec from an oversized scanned config")
        self.assertTrue(ssh._runs_commands("Include ~/.ssh/other\n"))
        self.assertFalse(ssh._runs_commands("Host *\n  KexAlgorithms x\n"))


if __name__ == "__main__":
    unittest.main()
