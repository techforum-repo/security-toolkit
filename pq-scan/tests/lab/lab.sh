#!/bin/sh
# pq-scan lab: one local OpenSSL 3.5 s_server per scenario, then pq-scan against all of them.
# Runs inside alpine:3.22 (see run-lab.sh). Nothing outside the container is contacted.
set -e
apk add -q openssl python3 openssh-server openssh-client openssh-keygen gnupg softhsm opensc >/dev/null 2>&1
W=/tmp/lab; mkdir -p $W && cd $W
q(){ "$@" >/dev/null 2>&1; }

# ---- CAs
q openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -keyout ec-ca.key -out ec-ca.pem -days 3650 -nodes -subj "/CN=Lab ECDSA Root"
q openssl req -x509 -newkey mldsa65 -keyout pq-ca.key -out pq-ca.pem -days 3650 -nodes -subj "/CN=Lab ML-DSA Root"
q openssl req -x509 -newkey mldsa87 -keyout pq87-ca.key -out pq87-ca.pem -days 3650 -nodes -subj "/CN=Lab ML-DSA-87 Root"
q openssl req -x509 -newkey rsa:2048 -keyout rsa-ca.key -out rsa-ca.pem -days 3650 -nodes -subj "/CN=Lab RSA Root"
cat ec-ca.pem pq-ca.pem pq87-ca.pem rsa-ca.pem > roots.pem

# leaf NAME KEYSPEC CA DAYS [DIGEST]
leaf(){
  q openssl req -newkey $2 -keyout $1.key -out $1.csr -nodes -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost"
  q openssl x509 -req -in $1.csr -CA $3.pem -CAkey $3.key -out $1.pem -days $4 ${5:+-$5} -copy_extensions copy
}
leaf ec    "ec -pkeyopt ec_paramgen_curve:P-256" ec-ca  90
leaf pq    mldsa44                               pq-ca  90
leaf pq87  mldsa87                               pq87-ca 90
leaf mixed mldsa44                               ec-ca  90
leaf soon  "ec -pkeyopt ec_paramgen_curve:P-256" ec-ca  10
leaf long  "ec -pkeyopt ec_paramgen_curve:P-256" ec-ca  800
leaf rsa   rsa:2048                              rsa-ca 90
# legacy: RSA 1024 signed with SHA-1 (needs SECLEVEL=0 on both sides)
q openssl req -newkey rsa:1024 -keyout weak.key -out weak.csr -nodes -subj "/CN=localhost"
q openssl x509 -req -in weak.csr -CA rsa-ca.pem -CAkey rsa-ca.key -out weak.pem -days 90 -sha1
q openssl dhparam -out dh1024.pem 1024
# a second identity, served only when no SNI is sent (EP-003)
q openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -keyout dflt.key -out dflt.pem -days 90 -nodes -subj "/CN=default.invalid"

# OIDC discovery and JWKS documents (EP-005/007/010); key material is fake, only sizes matter
mkdir -p www/.well-known
python3 - <<'PY'
import base64, json
b = lambda n, x: base64.urlsafe_b64encode(bytes([x]) * n).rstrip(b"=").decode()
json.dump({"issuer": "http://localhost:4430", "jwks_uri": "http://localhost:4430/jwks.json",
           "id_token_signing_alg_values_supported": ["RS256", "ES256", "none"]}, open("www/.well-known/openid-configuration", "w"))
json.dump({"keys": [{"kty": "RSA", "kid": "rsa1024", "alg": "RS256", "n": b(128, 0xC1), "e": "AQAB"},
                    {"kty": "EC", "kid": "ec1", "alg": "ES256", "crv": "P-256", "x": b(32, 1), "y": b(32, 2)},
                    {"kty": "oct", "kid": "shared", "k": b(32, 3)}]}, open("www/jwks.json", "w"))
json.dump({"keys": [{"kty": "AKP", "kid": "pq1", "alg": "ML-DSA-65", "pub": b(1952, 4)}]}, open("www/pq-jwks.json", "w"))
PY

# serve PORT CERT [s_server args...]
serve(){ p=$1; c=$2; shift 2; openssl s_server -accept $p -cert $c.pem -key $c.key -www -quiet "$@" >/tmp/s$p.log 2>&1 & }
serve 4401 pq      -groups X25519MLKEM768:X25519
serve 4402 weak    -groups X25519:secp256r1 -cipher "ALL:@SECLEVEL=0"
serve 4403 ec      -groups X25519:X25519MLKEM768 -serverpref
serve 4404 ec      -groups SecP256r1MLKEM768:X25519 -serverpref
serve 4405 ec      -groups SecP256r1MLKEM768
serve 4406 ec      -groups secp384r1
serve 4407 soon
serve 4408 long
serve 4409 ec      -groups MLKEM1024:X25519MLKEM768:X25519
serve 4410 pq87    -groups SecP384r1MLKEM1024:X25519MLKEM768 -serverpref -ciphersuites TLS_AES_256_GCM_SHA384
serve 4412 rsa     -dhparam dh1024.pem -cipher "DHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0" -tls1_2
serve 4413 mixed
serve 4414 rsa     -cipher "NULL-SHA256:@SECLEVEL=0" -tls1_2
(printf 'HTTP/1.0 200 OK\r\n\r\nnot tls\n' | nc -lk -p 4411 >/dev/null 2>&1 &) || true
# phase 2
serve 4415 ec      -dcert rsa.pem -dkey rsa.key                      # ECDSA and RSA certificates
serve 4416 ec      -verify 1 -CAfile ec-ca.pem                        # client certificate requested
serve 4417 ec      -Verify 1 -CAfile ec-ca.pem                        # client certificate required
serve 4419 dflt    -servername localhost -cert2 ec.pem -key2 ec.key   # different certificate without SNI
L=/app/tests/lab/servers.py
python3 $L smtp 4420 $W/ec.pem $W/ec.key >/tmp/s4420.log 2>&1 &
python3 $L smtp 4421 $W/ec.pem $W/ec.key classical >/tmp/s4421.log 2>&1 &
python3 $L dns 5353 >/tmp/s5353.log 2>&1 &
python3 $L http 4430 $W/www >/tmp/s4430.log 2>&1 &
python3 $L oldssh 4425 >/tmp/s4425.log 2>&1 &
# phase 3: SSH servers (modern, pre-PQ with a 1024-bit RSA host key, weak extras)
S=$W/ssh; mkdir -p $S
ssh-keygen -q -t ed25519 -N "" -f $S/host_ed25519 && ssh-keygen -q -t rsa -b 1024 -N "" -f $S/host_rsa1024
sshd_on() {  # port hostkey extra-config...
  p=$1 k=$2; shift 2
  printf 'Port %s\nListenAddress 127.0.0.1\nHostKey %s\nPidFile %s/%s.pid\n' $p $k $S $p > $S/sshd_$p
  for line in "$@"; do echo "$line" >> $S/sshd_$p; done
  /usr/sbin/sshd -f $S/sshd_$p -D -e >/tmp/s$p.log 2>&1 &
}
sshd_on 4422 $S/host_ed25519
sshd_on 4423 $S/host_rsa1024 "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256" "RequiredRSASize 1024"
sshd_on 4424 $S/host_ed25519 "KexAlgorithms +diffie-hellman-group14-sha1,diffie-hellman-group1-sha1" "Ciphers +aes128-cbc,3des-cbc" "MACs +hmac-md5"
# phase 3: local key directories (one with problems, one clean)
mkdir -p $W/keys-bad $W/keys-good
ssh-keygen -q -t rsa -b 2048 -N "" -C bad -f $W/keys-bad/id_rsa
ssh-keygen -q -t ed25519 -N "a passphrase" -C ok -f $W/keys-bad/id_ed25519
ssh-keygen -q -t rsa -b 1024 -N "" -f $W/old1024 && cat $W/old1024.pub $W/keys-bad/id_ed25519.pub > $W/keys-bad/authorized_keys
printf 'Host *\n  KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n  Ciphers +aes128-cbc\n' > $W/keys-bad/config
ssh-keygen -q -t ed25519 -N "a passphrase" -C ok -f $W/keys-good/id_ed25519
# phase 4: one folder with every problem, one clean post-quantum folder
I=$W/inv; C=$W/inv-clean; mkdir -p $I/sub $C
cp rsa.pem $I/server.crt                                               # INV-001
cp rsa.key $I/server.key && chmod 644 $I/server.key                    # INV-006: no passphrase, readable by all
openssl pkey -in ec.key -aes256 -passout pass:x -out $I/protected.key 2>/dev/null && chmod 600 $I/protected.key
cp ec-ca.pem $I/sub/internal-ca.pem                                    # INV-002
q openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null -subj "/CN=old.lab" \
  -not_before 20190101000000Z -not_after 20200101000000Z -out $I/old.pem                     # INV-012
openssl x509 -in ec.pem -outform der -out $I/client.der
cp pq.pem $I/pq-leaf.pem                                               # INV-010
q openssl pkcs12 -export -legacy -in rsa.pem -inkey rsa.key -passout pass:labsecret -out $I/legacy.p12      # INV-004
q openssl pkcs12 -export -in ec.pem -inkey ec.key -passout pass:changeit -out $I/app.p12                    # INV-003, INV-011
q openssl pkcs12 -export -in ec.pem -inkey ec.key -passout pass:somethingelse -out $I/locked.p12           # ER-005
cp /etc/ssl/cert.pem $I/ca-bundle.pem                                  # INV-005
B=$(base64 -w0 rsa.pem)
printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: web-tls\ntype: kubernetes.io/tls\ndata:\n  tls.crt: %s\n' "$B" > $I/secret.yaml
printf -- '---\napiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: api\nspec:\n  secretName: api-tls\n' >> $I/secret.yaml   # INV-007
export GNUPGHOME=$W/gnupg; mkdir -p -m 700 $GNUPGHOME
q gpg --batch --passphrase "" --quick-gen-key "Lab Signer <lab@example.test>" rsa3072 sign never
gpg --batch --armor --export lab@example.test > $I/signer.asc 2>/dev/null   # INV-009
openssl pkey -in pq.key -aes256 -passout pass:x -out $C/pq.key 2>/dev/null && chmod 600 $C/pq.key
cp pq.pem $C/pq.crt
# Phase 6: an HSM token (SoftHSM) with RSA and EC key pairs and a certificate; apk's own RSA signing keys
M=/usr/lib/softhsm/libsofthsm2.so; mkdir -p /var/lib/softhsm/tokens
q softhsm2-util --init-token --free --label lab --pin 1234 --so-pin 5678
q pkcs11-tool --module $M --login --pin 1234 --keypairgen --key-type rsa:2048 --label release-rsa --id 01
q pkcs11-tool --module $M --login --pin 1234 --keypairgen --key-type EC:secp384r1 --label release-ec --id 02
openssl x509 -in rsa.pem -outform der -out /tmp/hsm.der
q pkcs11-tool --module $M --login --pin 1234 --write-object /tmp/hsm.der --type cert --label web-cert --id 03
sleep 2

cd /app
PYTHONDONTWRITEBYTECODE=1 python3 pq_scan.py --no-docker -q --cafile $W/roots.pem --format json --timeout 8 -j 8 ${SAVE_RAW:+--save-raw /out} -- \
  localhost:4401 localhost:4402 localhost:4403 localhost:4404 localhost:4405 localhost:4406 localhost:4407 \
  localhost:4408 localhost:4409 localhost:4411 localhost:4412 localhost:4413 localhost:4414 localhost:4499 \
  nonexistent.invalid > /tmp/default.json || true
PYTHONDONTWRITEBYTECODE=1 python3 pq_scan.py --no-docker -q --cafile $W/roots.pem --format json --profile cnsa2 --timeout 8 -- \
  localhost:4401 localhost:4410 > /tmp/cnsa2.json || true
PYTHONDONTWRITEBYTECODE=1 python3 pq_scan.py --no-docker -q --cafile $W/roots.pem --format json --timeout 8 -j 8 \
  --resolver 127.0.0.1:5353 -- \
  localhost:4401 localhost@127.0.0.1:4403 localhost:4415 localhost:4416 localhost:4417 localhost:4419 \
  smtp://localhost:4420 smtp://localhost:4421 oidc:http://localhost:4430 jwks:http://localhost:4430/pq-jwks.json \
  dns:www.legacy.test dns:signed.test dns:unsigned.test dns:nope.test > /tmp/phase2.json || true
PYTHONDONTWRITEBYTECODE=1 python3 pq_scan.py --no-docker -q --format json --timeout 8 -j 8 -- \
  ssh://localhost:4422 ssh://localhost:4423 ssh://localhost:4424 ssh://localhost:4425 ssh://localhost:4499 \
  ssh-local:$W/keys-bad ssh-local:$W/keys-good > /tmp/phase3.json || true
PQSCAN_KEYSTORE_PASS=labsecret PYTHONDONTWRITEBYTECODE=1 python3 pq_scan.py --no-docker -q --format json -- \
  files:$W/inv files:$W/inv-clean gpg:$W/gnupg truststores: files:$W/nothing-here > /tmp/phase4.json || true
PYTHONDONTWRITEBYTECODE=1 python3 pq_scan.py --no-docker -q --format json -- \
  pkcs11:$M pkcs11:/nonexistent.so signing: > /tmp/phase6.json || true
for f in /tmp/s44*.log /tmp/s4425.log /tmp/s5353.log; do [ -s $f ] && { echo "== $f"; head -3 $f; }; done
PYTHONDONTWRITEBYTECODE=1 python3 tests/lab/check_lab.py /tmp/default.json /tmp/cnsa2.json /tmp/phase2.json /tmp/phase3.json /tmp/phase4.json /tmp/phase6.json
