# pq-scan with everything it can use: OpenSSL 3.5 (ML-KEM), ssh, gpg, pkcs11-tool, git.
#   docker build -t pq-scan .
#   docker run --rm pq-scan www.example.com
#   docker run --rm -v "$PWD":/src:ro pq-scan code:/src
FROM alpine:3.22
RUN apk add --no-cache python3 openssl openssh-client openssh-keygen gnupg opensc git ca-certificates \
 && git config --system safe.directory "*" \
 && adduser -D -h /home/pq pq
COPY pq_scan.py /app/pq_scan.py
COPY pqscan /app/pqscan
ENV PYTHONDONTWRITEBYTECODE=1
USER pq
WORKDIR /home/pq
ENTRYPOINT ["python3", "/app/pq_scan.py", "--no-docker"]
