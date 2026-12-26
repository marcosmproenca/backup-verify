#!/usr/bin/env python3
"""Verify backup files for existence, size, age, archive readability, and SHA-256."""

from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import sys
import tarfile
import time
import urllib.error
import urllib.request
import zipfile
import zlib
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

TAR_SUFFIXES = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")
CHUNK_SIZE = 1024 * 1024
ARCHIVE_READ_CHUNK = 64 * 1024


@dataclass
class FileResult:
    path: str
    ok: bool
    size_bytes: int | None = None
    age_hours: float | None = None
    archive_check: str = "skipped"
    sha256: str | None = None
    sha256_check: str = "skipped"
    errors: list[str] = field(default_factory=list)


def format_utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def sidecar_path(backup_path: Path) -> Path:
    return Path(f"{backup_path}.sha256")


def read_sidecar_hash(path: Path) -> str:
    content = path.read_text(encoding="utf-8").strip()
    if not content:
        raise ValueError("sidecar file is empty")
    first_line = content.splitlines()[0].strip()
    token = first_line.split()[0].lower()
    if len(token) != 64 or any(c not in "0123456789abcdef" for c in token):
        raise ValueError(f"invalid SHA-256 digest in sidecar: {first_line!r}")
    return token


def write_sidecar_hash(backup_path: Path, digest: str) -> Path:
    target = sidecar_path(backup_path)
    target.write_text(f"{digest}  {backup_path.name}\n", encoding="utf-8")
    return target


def is_tar_archive(path: Path) -> bool:
    name = path.name.lower()
    return any(name.endswith(suffix) for suffix in TAR_SUFFIXES)


def test_zip(path: Path) -> None:
    with zipfile.ZipFile(path, "r") as zf:
        bad_member = zf.testzip()
        if bad_member is not None:
            raise zipfile.BadZipFile(f"CRC check failed for member: {bad_member}")


def test_tar(path: Path) -> None:
    with tarfile.open(path, "r:*") as tf:
        for member in tf.getmembers():
            # Reading member payloads catches truncated or corrupt compressed streams
            # that a header-only listing would miss.
            if member.isfile():
                extracted = tf.extractfile(member)
                if extracted is None:
                    raise tarfile.ReadError(f"could not read member: {member.name}")
                with extracted:
                    while extracted.read(ARCHIVE_READ_CHUNK):
                        pass


def verify_file(
    path: Path,
    *,
    min_bytes: int,
    max_age_hours: float | None,
    check_sha256: bool,
    write_sha256: bool,
    now: float,
) -> FileResult:
    result = FileResult(path=str(path), ok=True)

    if not path.exists():
        result.ok = False
        result.errors.append("file not found")
        return result

    if not path.is_file():
        result.ok = False
        result.errors.append("path is not a regular file")
        return result

    stat = path.stat()
    result.size_bytes = stat.st_size
    result.age_hours = round((now - stat.st_mtime) / 3600.0, 2)

    if stat.st_size < min_bytes:
        result.ok = False
        result.errors.append(f"size {stat.st_size} bytes is below minimum {min_bytes}")

    if max_age_hours is not None and (now - stat.st_mtime) / 3600.0 > max_age_hours:
        result.ok = False
        result.errors.append(
            f"age {result.age_hours:.2f}h exceeds maximum {max_age_hours:.2f}h"
        )

    lower_name = path.name.lower()
    if lower_name.endswith(".zip"):
        try:
            test_zip(path)
            result.archive_check = "ok"
        except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, EOFError, zlib.error) as exc:
            result.ok = False
            result.archive_check = "failed"
            result.errors.append(f"zip check failed: {exc}")
    elif is_tar_archive(path):
        try:
            test_tar(path)
            result.archive_check = "ok"
        except (tarfile.TarError, OSError, EOFError, zlib.error, lzma.LZMAError) as exc:
            result.ok = False
            result.archive_check = "failed"
            result.errors.append(f"tar check failed: {exc}")

    if check_sha256 or write_sha256:
        try:
            digest = compute_sha256(path)
            result.sha256 = digest
        except OSError as exc:
            result.ok = False
            result.sha256_check = "failed"
            result.errors.append(f"could not compute SHA-256: {exc}")
            return result

        if check_sha256:
            sc_path = sidecar_path(path)
            if not sc_path.is_file():
                result.ok = False
                result.sha256_check = "missing"
                result.errors.append(f"SHA-256 sidecar not found: {sc_path.name}")
            else:
                try:
                    expected = read_sidecar_hash(sc_path)
                    if digest == expected:
                        result.sha256_check = "ok"
                    else:
                        result.ok = False
                        result.sha256_check = "mismatch"
                        result.errors.append(
                            f"SHA-256 mismatch (expected {expected[:12]}..., got {digest[:12]}...)"
                        )
                except (OSError, ValueError) as exc:
                    result.ok = False
                    result.sha256_check = "failed"
                    result.errors.append(f"invalid SHA-256 sidecar: {exc}")

        if write_sha256 and result.ok:
            try:
                write_sidecar_hash(path, digest)
                if not check_sha256:
                    result.sha256_check = "written"
            except OSError as exc:
                result.ok = False
                result.sha256_check = "failed"
                result.errors.append(f"could not write SHA-256 sidecar: {exc}")

    return result


def collect_from_directory(directory: Path, pattern: str, recursive: bool) -> list[Path]:
    if not directory.exists():
        raise FileNotFoundError(f"directory not found: {directory}")
    if not directory.is_dir():
        raise NotADirectoryError(f"not a directory: {directory}")

    matcher = directory.rglob if recursive else directory.glob
    files = [
        p
        for p in matcher(pattern)
        if p.is_file() and not p.name.endswith(".sha256")
    ]
    return sorted(files)


def collect_from_manifest(manifest_path: Path) -> list[Path]:
    if not manifest_path.exists():
        raise FileNotFoundError(f"manifest not found: {manifest_path}")
    if not manifest_path.is_file():
        raise ValueError(f"manifest is not a file: {manifest_path}")

    entries: list[Path] = []
    base_dir = manifest_path.parent
    for raw_line in manifest_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        candidate = Path(line)
        if not candidate.is_absolute():
            candidate = base_dir / candidate
        entries.append(candidate)
    return entries


def send_webhook(url: str, message: str, timeout: float) -> tuple[bool, str]:
    if not url.startswith(("http://", "https://")):
        return False, "webhook URL must use http:// or https://"

    payload = json.dumps({"text": message, "content": message}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            if 200 <= status < 300:
                return True, f"HTTP {status}"
            return False, f"unexpected HTTP {status}"
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}: {exc.reason}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return False, str(exc)


def format_text_report(report: dict) -> str:
    lines: list[str] = []
    if report["error"]:
        lines.append(f"ERROR: {report['error']}")

    for item in report["results"]:
        status = "PASS" if item["ok"] else "FAIL"
        details: list[str] = []
        if item["size_bytes"] is not None:
            details.append(f"size={item['size_bytes']}B")
        if item["age_hours"] is not None:
            details.append(f"age={item['age_hours']:.2f}h")
        if item["archive_check"] != "skipped":
            details.append(f"archive={item['archive_check']}")
        if item["sha256_check"] != "skipped":
            details.append(f"sha256={item['sha256_check']}")
        suffix = f" ({', '.join(details)})" if details else ""
        lines.append(f"[{status}] {item['path']}{suffix}")
        for err in item["errors"]:
            lines.append(f"       - {err}")

    summary = report["summary"]
    lines.append(
        f"Checked {summary['total']} file(s): {summary['passed']} passed, {summary['failed']} failed."
    )
    return "\n".join(lines)


def build_webhook_message(report: dict) -> str:
    if report["error"]:
        return f"backup-verify failed: {report['error']}"
    failed = [item for item in report["results"] if not item["ok"]]
    lines = [f"backup-verify failed ({len(failed)}/{report['summary']['total']}):"]
    for item in failed[:10]:
        reason = "; ".join(item["errors"])
        lines.append(f"- {item['path']}: {reason}")
    if len(failed) > 10:
        lines.append(f"- ... and {len(failed) - 10} more")
    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="backup-verify",
        description="Verify backup files for existence, size, age, archive integrity, and SHA-256.",
    )
    parser.add_argument(
        "directory",
        nargs="?",
        help="Directory containing backup files to verify.",
    )
    parser.add_argument(
        "--manifest",
        help="Text file listing backup paths (one per line, # for comments).",
    )
    parser.add_argument(
        "--pattern",
        default="*",
        help="Glob pattern used when scanning a directory (default: *).",
    )
    parser.add_argument(
        "--recursive",
        action="store_true",
        help="Search subdirectories recursively when scanning a directory.",
    )
    parser.add_argument(
        "--min-bytes",
        type=int,
        default=1,
        help="Minimum acceptable file size in bytes (default: 1).",
    )
    parser.add_argument(
        "--max-age-hours",
        type=float,
        default=None,
        help="Maximum acceptable file age in hours.",
    )
    parser.add_argument(
        "--check-sha256",
        action="store_true",
        help="Verify each file against its <file>.sha256 sidecar.",
    )
    parser.add_argument(
        "--write-sha256",
        action="store_true",
        help="Write a <file>.sha256 sidecar for each file that passes checks.",
    )
    parser.add_argument(
        "--webhook-url",
        default=None,
        help="POST a JSON alert ({text, content}) to this URL if any check fails.",
    )
    parser.add_argument(
        "--webhook-timeout",
        type=float,
        default=10.0,
        help="Webhook request timeout in seconds (default: 10).",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        dest="output_format",
        help="Output format (default: text).",
    )
    args = parser.parse_args(argv)

    if bool(args.directory) == bool(args.manifest):
        parser.error("provide either a directory path or --manifest, not both")
    if args.min_bytes < 0:
        parser.error("--min-bytes must be >= 0")
    if args.max_age_hours is not None and args.max_age_hours < 0:
        parser.error("--max-age-hours must be >= 0")
    if args.webhook_timeout <= 0:
        parser.error("--webhook-timeout must be > 0")

    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    now = time.time()

    report: dict = {
        "timestamp": format_utc(now),
        "ok": True,
        "error": None,
        "results": [],
        "summary": {"total": 0, "passed": 0, "failed": 0},
    }

    try:
        if args.manifest:
            paths = collect_from_manifest(Path(args.manifest))
        else:
            paths = collect_from_directory(
                Path(args.directory),
                args.pattern,
                args.recursive,
            )
    except (OSError, ValueError) as exc:
        report["ok"] = False
        report["error"] = str(exc)
        paths = []

    if report["error"] is None and not paths:
        report["ok"] = False
        if args.manifest:
            report["error"] = f"manifest contains no entries: {args.manifest}"
        else:
            report["error"] = f"no files matched pattern {args.pattern!r} in {args.directory}"

    results: list[FileResult] = []
    for path in paths:
        res = verify_file(
            path,
            min_bytes=args.min_bytes,
            max_age_hours=args.max_age_hours,
            check_sha256=args.check_sha256,
            write_sha256=args.write_sha256,
            now=now,
        )
        results.append(res)

    passed = sum(1 for r in results if r.ok)
    failed = len(results) - passed
    report["results"] = [asdict(r) for r in results]
    report["summary"] = {"total": len(results), "passed": passed, "failed": failed}
    if failed > 0:
        report["ok"] = False

    if not report["ok"] and args.webhook_url:
        sent, detail = send_webhook(
            args.webhook_url,
            build_webhook_message(report),
            args.webhook_timeout,
        )
        report["webhook"] = {"sent": sent, "detail": detail}
        if not sent:
            print(f"warning: webhook delivery failed: {detail}", file=sys.stderr)

    if args.output_format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(format_text_report(report))

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
