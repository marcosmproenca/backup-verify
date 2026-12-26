# backup-verify

Checks backup files in a directory or manifest for existence, minimum size, maximum age, archive readability (`.zip`, `.tar`, `.tar.gz`, `.tgz`), and optional SHA-256 sidecar hashes. Exits `0` when every check passes and `1` when any check fails.

## Why

Backups fail quietly: a cron job writes a 0-byte dump, stops running after a certificate expires, or leaves behind a truncated tarball. Checking the files directly from a separate schedule catches those failures before a restore is needed.

## Usage

```sh
# Check all .tar.gz files modified within the last 26 hours and at least 10 MB
python backup_verify.py /var/backups/db --pattern "*.tar.gz" --min-bytes 10485760 --max-age-hours 26

# Generate .sha256 sidecars after a backup run
python backup_verify.py /var/backups/db --pattern "*.tar.gz" --write-sha256

# Verify against existing .sha256 sidecars and alert a webhook on failure
python backup_verify.py /var/backups/db --check-sha256 --webhook-url https://hooks.example.com/alerts

# Verify an explicit list of files and emit JSON
python backup_verify.py --manifest backups.txt --format json
```

Example output:

```text
[PASS] /var/backups/db/app-2026-12-26.tar.gz (size=48291042B, age=2.14h, archive=ok, sha256=ok)
[FAIL] /var/backups/db/app-2026-12-25.tar.gz (size=0B, age=26.40h, archive=failed, sha256=missing)
       - size 0 bytes is below minimum 1048576
       - age 26.40h exceeds maximum 24.00h
       - tar check failed: empty file
       - SHA-256 sidecar not found: app-2026-12-25.tar.gz.sha256
Checked 2 file(s): 1 passed, 1 failed.
```

## Options

| Flag | Default | Description |
| --- | --- | --- |
| `--manifest PATH` | none | Plain-text list of backup paths (one per line, `#` for comments). Mutually exclusive with `directory`. |
| `--pattern GLOB` | `*` | Glob filter for directory scans. Sidecar `*.sha256` files are ignored. |
| `--recursive` | off | Scan subdirectories recursively. |
| `--min-bytes N` | `1` | Minimum acceptable file size in bytes. |
| `--max-age-hours H` | none | Maximum acceptable file age in hours based on `mtime`. |
| `--check-sha256` | off | Compare each file against `<file>.sha256`. |
| `--write-sha256` | off | Write `<file>.sha256` for files that pass all checks. |
| `--webhook-url URL` | none | POST `{"text": ..., "content": ...}` JSON on failure only (HTTP/HTTPS). |
| `--webhook-timeout S` | `10` | Webhook timeout in seconds. |
| `--format {text,json}` | `text` | Output format. |

## Requirements

- Python 3.10 or newer (standard library only).
- Docker is optional; a `python:3.12-slim` `Dockerfile` is included:
  `docker run --rm -v /var/backups:/backups:ro backup-verify /backups --max-age-hours 26`

## Limitations

- Does not restore backups or validate database dumps/application data inside an archive.
- Reads only local or mounted paths; it does not speak S3, SFTP, or remote APIs.
- Age checks rely on filesystem `mtime`, which can change during file copies unless preserved.
- SHA-256 verification detects bit rot or tampering against the sidecar, not compromise of both files together.
- Webhook alerts support simple JSON `{text, content}` receivers (Slack, Discord, Teams-compatible); there is no retry queue or alert deduplication.
