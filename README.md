# Security Toolkit

Standalone security tools, most of them built alongside the Security Series articles on
Medium. Each folder is a self-contained tool with its own README. Clone the repo, `cd` into a
tool and follow its README.

| Tool | What it does | Status |
|---|---|---|
| [pq-scan](pq-scan/) | Finds cryptography a quantum computer could break (TLS, SSH, keystores, code, dependencies, config, cloud KMS and signing) and recommends what to change. `docker run --rm ghcr.io/techforum-repo/pq-scan www.example.com` | 0.7.1: websites, mail and other servers, token keys, DNSSEC, SSH, files, keystores, trust stores, images, code and config, cloud, HSMs, signing; web UI, GitHub Action, CBOM and SARIF |

Only scan systems you own or are allowed to test.

## License

[MIT](LICENSE)
