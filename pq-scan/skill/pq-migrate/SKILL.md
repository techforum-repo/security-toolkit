---
name: pq-migrate
description: Turn a pq-scan JSON result into a post-quantum migration plan with the exact config changes for the stack it found. Use when the user has a pq-scan result (pq-scan --format json --include-raw) and asks what to change, how to fix the findings, or for a migration plan.
---

# pq-migrate

pq-scan finds the problems; it is deterministic and never guesses. This skill is the optional
second step: it reads the result and writes the changes for the user's actual stack. Everything
you recommend must trace back to a finding in the file.

## Input

A pq-scan JSON result, ideally saved with `--include-raw` (the UI's JSON download and the GitHub
Action's `result.json` include it). Read `results[]`: each has `target`, `kind`, `verdict`,
`findings[]` (`id`, `severity`, `title`, `detail`, `why`, `fix`) and `scan` (the raw data: probes,
hits with file and line, keys, items). If `changes` is present, lead with what is new.

## Output

A Markdown plan, in this order:

1. **Now** (high): one section per finding, with the concrete change.
2. **Next** (medium).
3. **Plan** (low): what to inventory and when to revisit; don't invent dates.
4. **Already good** (pass), in one short list.

For each change, give:

- **Where:** the file and line from `scan.hits`, the server, or the cloud resource.
- **Change:** the exact config or code edit for the software pq-scan saw. For example:
  - nginx `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` and the OpenSSL 3.5 requirement
  - an OpenSSH `KexAlgorithms` line
  - a Go version bump
  - an AWS `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` policy
- **Check:** the pq-scan target to run again to confirm the fix.

## Rules

- Use only the stack the result shows (runtime versions in `scan.deps`, banners, Dockerfile
  bases). If the stack is unknown, say what to check rather than assume one.
- Don't recommend pure ML-KEM or ML-DSA where hybrids are the deployable choice today: TLS and SSH
  use hybrids, and public CAs don't issue ML-DSA certificates yet.
- Committed private keys (CODE-004): rotate first, then clean history. Removing the file alone
  doesn't help.
- Don't touch anything the user didn't scan, and never claim a fix is verified until a re-scan shows it.
