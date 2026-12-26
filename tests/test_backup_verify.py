from __future__ import annotations

import io
import json
import os
import tarfile
import tempfile
import time
import unittest
import urllib.error
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import backup_verify


def make_tar_gz(path: Path, filename: str = "dump.sql", payload: bytes = b"SELECT 1;\n") -> Path:
    with tarfile.open(path, "w:gz") as tf:
        info = tarfile.TarInfo(name=filename)
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    return path


def make_zip(path: Path, filename: str = "dump.sql", payload: bytes = b"SELECT 1;\n") -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(filename, payload)
    return path


def run_cli(args: list[str]) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
        code = backup_verify.main(args)
    return code, stdout_buf.getvalue(), stderr_buf.getvalue()


class BackupVerifyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_healthy_tar_gz_and_zip(self) -> None:
        make_tar_gz(self.root / "db.tar.gz", payload=b"data" * 100)
        make_zip(self.root / "files.zip", payload=b"notes" * 100)

        code, out, _ = run_cli([str(self.root), "--min-bytes", "50", "--max-age-hours", "1"])
        self.assertEqual(code, 0)
        self.assertIn("[PASS]", out)
        self.assertIn("2 passed, 0 failed", out)

    def test_empty_and_too_small_file(self) -> None:
        empty = self.root / "empty.sql"
        empty.write_bytes(b"")
        small = self.root / "small.sql"
        small.write_bytes(b"tiny")

        code, out, _ = run_cli([str(self.root), "--min-bytes", "100", "--format", "json"])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertFalse(data["ok"])
        self.assertEqual(data["summary"]["failed"], 2)
        for item in data["results"]:
            self.assertTrue(any("below minimum 100" in err for err in item["errors"]))

    def test_corrupted_tar_gz_and_zip(self) -> None:
        bad_tar = self.root / "corrupt.tar.gz"
        bad_tar.write_bytes(b"not a gzip archive at all")
        bad_zip = self.root / "corrupt.zip"
        bad_zip.write_bytes(b"PK\x03\x04corrupted")

        code, out, _ = run_cli([str(self.root), "--format", "json"])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["summary"]["failed"], 2)
        checks = {Path(item["path"]).name: item["archive_check"] for item in data["results"]}
        self.assertEqual(checks["corrupt.tar.gz"], "failed")
        self.assertEqual(checks["corrupt.zip"], "failed")

    def test_truncated_tar_gz_payload(self) -> None:
        payload = bytes((i * 73) % 256 for i in range(50000))
        archive = make_tar_gz(self.root / "trunc.tar.gz", payload=payload)
        raw = archive.read_bytes()
        archive.write_bytes(raw[: len(raw) // 2])

        code, out, _ = run_cli([str(self.root), "--format", "json"])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["results"][0]["archive_check"], "failed")

    def test_stale_file(self) -> None:
        archive = make_tar_gz(self.root / "old.tar.gz")
        old_ts = time.time() - (48 * 3600)
        os.utime(archive, (old_ts, old_ts))

        code, out, _ = run_cli([str(self.root), "--max-age-hours", "24", "--format", "json"])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertTrue(
            any("exceeds maximum 24.00h" in err for err in data["results"][0]["errors"])
        )

    def test_sha256_write_match_and_mismatch(self) -> None:
        archive = make_tar_gz(self.root / "daily.tar.gz", payload=b"snapshot-1")

        code, _, _ = run_cli([str(self.root), "--write-sha256"])
        self.assertEqual(code, 0)
        sidecar = Path(f"{archive}.sha256")
        self.assertTrue(sidecar.is_file())

        code, out, _ = run_cli([str(self.root), "--check-sha256", "--format", "json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["results"][0]["sha256_check"], "ok")

        # Tamper with sidecar to simulate a checksum mismatch.
        sidecar.write_text(f"{'0' * 64}  {archive.name}\n", encoding="utf-8")
        code, out, _ = run_cli([str(self.root), "--check-sha256", "--format", "json"])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["results"][0]["sha256_check"], "mismatch")

    def test_sha256_missing_sidecar(self) -> None:
        make_tar_gz(self.root / "nosidecar.tar.gz")

        code, out, _ = run_cli([str(self.root), "--check-sha256", "--format", "json"])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["results"][0]["sha256_check"], "missing")

    def test_missing_directory(self) -> None:
        missing = self.root / "does-not-exist"
        code, out, _ = run_cli([str(missing), "--format", "json"])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertFalse(data["ok"])
        self.assertIn("directory not found", data["error"])

    def test_empty_directory_with_pattern(self) -> None:
        make_zip(self.root / "only.zip")
        code, out, _ = run_cli([str(self.root), "--pattern", "*.tar.gz", "--format", "json"])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertIn("no files matched pattern", data["error"])

    def test_manifest_mode(self) -> None:
        good = make_tar_gz(self.root / "ok.tar.gz")
        manifest = self.root / "backups.txt"
        manifest.write_text(
            f"# daily backup list\n\n{good.name}\nmissing.tar.gz\n",
            encoding="utf-8",
        )

        code, out, _ = run_cli(["--manifest", str(manifest), "--format", "json"])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["summary"]["passed"], 1)
        self.assertEqual(data["summary"]["failed"], 1)

    def test_webhook_called_only_on_failure(self) -> None:
        make_tar_gz(self.root / "good.tar.gz")
        fake_response = mock.MagicMock()
        fake_response.status = 204
        fake_response.__enter__.return_value = fake_response
        fake_response.__exit__.return_value = False

        with mock.patch("urllib.request.urlopen", return_value=fake_response) as mocked:
            code, _, _ = run_cli(
                [str(self.root), "--webhook-url", "https://example.invalid/hook"]
            )
            self.assertEqual(code, 0)
            mocked.assert_not_called()

        (self.root / "bad.zip").write_bytes(b"corrupt")
        with mock.patch("urllib.request.urlopen", return_value=fake_response) as mocked:
            code, out, _ = run_cli(
                [
                    str(self.root),
                    "--webhook-url",
                    "https://example.invalid/hook",
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(code, 1)
            mocked.assert_called_once()
            sent_request = mocked.call_args.args[0]
            payload = json.loads(sent_request.data.decode("utf-8"))
            self.assertIn("text", payload)
            self.assertIn("content", payload)
            self.assertIn("bad.zip", payload["text"])
            self.assertTrue(json.loads(out)["webhook"]["sent"])

    def test_webhook_error_reported_cleanly(self) -> None:
        (self.root / "bad.zip").write_bytes(b"corrupt")
        with mock.patch(
            "urllib.request.urlopen",
            side_effect=urllib.error.URLError("connection refused"),
        ):
            code, out, err = run_cli(
                [
                    str(self.root),
                    "--webhook-url",
                    "https://example.invalid/hook",
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(code, 1)
            self.assertIn("webhook delivery failed", err)
            self.assertFalse(json.loads(out)["webhook"]["sent"])


if __name__ == "__main__":
    unittest.main()
