"""Check the lab scan results against the rules each scenario must and must not trigger."""
import json
import sys

# target: (must include, must not include)
DEFAULT = {
    "localhost:4401": ({"KX-007", "ID-006"}, {"KX-001", "ID-001", "ID-003", "HY-005"}),            # PQ chain + PQ KEX
    "localhost:4402": ({"KX-001", "PR-002", "PR-003", "PR-004", "HY-001", "HY-002", "ID-001"}, {"KX-007"}),  # legacy
    "localhost:4403": ({"KX-002"}, {"KX-001", "KX-007"}),                                         # PQ not preferred
    "localhost:4404": ({"KX-002", "KX-003"}, {"KX-007"}),                                         # no X25519MLKEM768
    "localhost:4405": ({"KX-008", "KX-003"}, {"KX-001"}),                                         # PQ only, uncommon group
    "localhost:4406": ({"KX-001", "KX-005"}, {"KX-007"}),                                         # HRR to P-384
    "localhost:4407": ({"HY-004"}, {"HY-003"}),                                                   # expires in 10 days
    "localhost:4408": ({"HY-006"}, set()),                                                        # 800-day leaf
    "localhost:4409": ({"KX-006"}, set()),                                                        # pure ML-KEM
    "localhost:4411": ({"ER-003"}, set()),                                                        # not TLS
    "localhost:4412": ({"PR-005", "PR-001", "PR-008"}, {"ER-003"}),                               # 1024-bit DHE, TLS 1.2 only
    "localhost:4413": ({"ID-005", "ID-003"}, {"ID-006"}),                                         # ML-DSA leaf, ECDSA CA
    "localhost:4414": ({"PR-006", "PR-008"}, set()),                                              # NULL cipher only
    "localhost:4499": ({"ER-002"}, set()),                                                        # nothing listening
    "nonexistent.invalid:443": ({"ER-001"}, set()),                                               # DNS
}
CNSA2 = {
    "localhost:4401": ({"CN-001", "CN-002"}, {"CN-003"}),     # X25519MLKEM768 + ML-DSA-44 leaf
    "localhost:4410": ({"KX-007", "ID-006"}, {"CN-001", "CN-002", "CN-003"}),   # fully CNSA 2.0: ML-KEM-1024,
}                                                                               # ML-DSA-87 chain, AES-256


PHASE2 = {
    "localhost@127.0.0.1:4403": ({"EP-001"}, set()),                          # origin differs from the edge (4401)
    "localhost:4401": (set(), {"EP-001"}),                                    # the edge itself gets no EP-001
    "localhost:4415": ({"ID-008"}, set()),                                    # ECDSA + RSA certificates
    "localhost:4416": ({"ID-009", "KX-007"}, set()),                          # client cert requested
    "localhost:4417": ({"ID-009", "KX-007"}, {"ER-003", "KX-004"}),           # client cert required
    "localhost:4419": ({"EP-003"}, set()),                                    # other cert without SNI
    "smtp://localhost:4420": ({"KX-007"}, {"EP-004"}),                        # STARTTLS with PQ
    "smtp://localhost:4421": ({"EP-004", "KX-001"}, {"KX-007"}),              # STARTTLS, classical only
    "oidc:http://localhost:4430": ({"EP-005", "EP-007"}, {"EP-010"}),         # RSA-1024, oct key, alg none
    "jwks:http://localhost:4430/pq-jwks.json": ({"EP-010"}, {"EP-005"}),      # ML-DSA only
    "dns:www.legacy.test": ({"EP-006", "EP-008", "EP-009"}, set()),           # RSASHA1, no DS
    "dns:signed.test": ({"EP-006"}, {"EP-008", "EP-009"}),                    # ECDSA with DS
    "dns:unsigned.test": ({"EP-009"}, {"EP-006"}),                            # no DNSKEY
    "dns:nope.test": ({"ER-001"}, set()),                                     # NXDOMAIN
}

W = "/tmp/lab"
PHASE3 = {
    "ssh://localhost:4422": ({"SSH-008", "SSH-003"}, {"SSH-001", "SSH-002", "SSH-004", "SSH-005", "SSH-009"}),   # OpenSSH 10 defaults
    "ssh://localhost:4423": ({"SSH-001", "SSH-004"}, {"SSH-008"}),                         # no hybrid, RSA-1024 host key
    "ssh://localhost:4424": ({"SSH-008", "SSH-002", "SSH-005"}, {"SSH-009"}),              # weak extras added
    "ssh://localhost:4425": ({"SSH-001", "SSH-002", "SSH-004", "SSH-005", "SSH-009"}, {"SSH-008"}),  # pre-2024 server
    "ssh://localhost:4499": ({"ER-002"}, set()),                                           # nothing listening
    f"ssh-local:{W}/keys-bad": ({"SSH-005", "SSH-006", "SSH-007", "SSH-010"}, {"SSH-008"}),
    f"ssh-local:{W}/keys-good": ({"SSH-008"}, {"SSH-006", "SSH-007", "SSH-010"}),
}

PHASE4 = {
    f"files:{W}/inv": ({"INV-001", "INV-002", "INV-003", "INV-004", "INV-005", "INV-006", "INV-007",
                       "INV-009", "INV-010", "INV-011", "INV-012", "ER-005"}, set()),
    f"files:{W}/inv-clean": ({"INV-010"}, {"INV-001", "INV-006", "INV-002", "ER-005"}),
    f"gpg:{W}/gnupg": ({"INV-009"}, set()),
    "truststores:": ({"INV-005"}, set()),
    f"files:{W}/nothing-here": ({"ER-004"}, set()),
}

PHASE6 = {
    "pkcs11:/usr/lib/softhsm/libsofthsm2.so": ({"CLD-001"}, {"ER-004", "ER-005"}),
    "pkcs11:/nonexistent.so": ({"ER-004"}, set()),
    "signing:": ({"SIG-001"}, {"ER-005"}),                                           # apk's RSA repository keys
}


def check(path, expected):
    doc = json.load(open(path))
    got = {r["target"]: {f["id"] for f in r["findings"]} for r in doc["results"]}
    bad = 0
    for target, (must, mustnt) in expected.items():
        ids = got.get(target, set())
        missing, extra = must - ids, mustnt & ids
        status = "ok  " if not (missing or extra) else "FAIL"
        bad += status == "FAIL"
        print(f"{status} {target:<26} found {sorted(ids)}"
              + (f"  missing {sorted(missing)}" if missing else "") + (f"  unexpected {sorted(extra)}" if extra else ""))
    return bad


fails = check(sys.argv[1], DEFAULT) + check(sys.argv[2], CNSA2) + check(sys.argv[3], PHASE2) + check(sys.argv[4], PHASE3) + check(sys.argv[5], PHASE4) + check(sys.argv[6], PHASE6)
print(f"\n{'all scenarios passed' if not fails else f'{fails} scenario(s) failed'}")
sys.exit(1 if fails else 0)
