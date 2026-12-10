"""Platform differences: finding OpenSSL 3.5 off PATH (macOS + Homebrew), and Docker networking."""
import os
import shutil
import stat
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

import pq_scan
from pqscan import openssl


def fake_openssl(path, version, kems):
    with open(path, "w") as f:
        f.write(f'#!/bin/sh\ncase "$1" in version) echo "{version}";; list) printf "{kems}\\n";; esac\n')
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
    return path


class Detect(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d)

    def test_prefers_homebrew_over_libressl(self):
        libressl = fake_openssl(os.path.join(self.d, "openssl"), "LibreSSL 3.3.6", "")
        brew = fake_openssl(os.path.join(self.d, "brew-openssl"), "OpenSSL 3.6.0 1 Oct 2026", "MLKEM768")
        with mock.patch.object(openssl.shutil, "which", return_value=libressl), \
             mock.patch.object(openssl, "CANDIDATES", ("/nonexistent/openssl", brew)):
            o = openssl.detect()
        self.assertEqual(o.path, brew)
        self.assertTrue(o.ok)

    def test_reports_old_one_when_nothing_better(self):
        libressl = fake_openssl(os.path.join(self.d, "openssl"), "LibreSSL 3.3.6", "")
        with mock.patch.object(openssl.shutil, "which", return_value=libressl), \
             mock.patch.object(openssl, "CANDIDATES", ()):
            o = openssl.detect()
        self.assertEqual(o.path, libressl)
        self.assertFalse(o.ok)

    def test_explicit_path_wins(self):
        old = fake_openssl(os.path.join(self.d, "old"), "OpenSSL 3.0.13 30 Jan 2024", "")
        self.assertEqual(openssl.detect(old).path, old)


class DockerNetwork(unittest.TestCase):
    def cmd(self, platform, targets):
        args = SimpleNamespace(cafile=None, save_raw=None, quiet=True, profile="default", fail_on="never",
                               expiry_days=30, timeout=15, jobs=4, servername=None, include_raw=False)
        with mock.patch.object(pq_scan.sys, "platform", platform), \
             mock.patch.object(pq_scan.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="")) as run, \
             mock.patch("sys.stderr") as err:
            pq_scan.run_in_docker(args, targets)
        return run.call_args[0][0], "".join(c.args[0] for c in err.write.call_args_list)

    def test_linux_uses_host_network(self):
        self.assertIn("--network", self.cmd("linux", ["www.example.com"])[0])

    def test_macos_does_not_and_warns_about_localhost(self):
        cmd, err = self.cmd("darwin", ["www.example.com", "localhost:8443"])
        self.assertNotIn("--network", cmd)
        self.assertIn("localhost:8443", err)
        self.assertEqual(self.cmd("darwin", ["www.example.com"])[1], "")


if __name__ == "__main__":
    unittest.main()
