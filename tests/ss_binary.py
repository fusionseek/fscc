"""Offline archive tests. No downloaded program is executed."""
import hashlib
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

PROJECT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("deployment", PROJECT / "deploy-server.py")
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)


def archive(*members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:xz") as bundle:
        for name, data in members:
            entry = tarfile.TarInfo(name)
            if isinstance(data, bytes):
                entry.size = len(data)
                bundle.addfile(entry, io.BytesIO(data))
            else:
                entry.type, entry.linkname = data, "sslocal"
                bundle.addfile(entry)
    return buf.getvalue()


def response(status, body=b"", location=None):
    result = io.BytesIO(body)
    result.status = status
    result.getheader = lambda name: location
    return result


class ArchiveTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = Path(tmp.name) / "test.tar.xz"
        self.https = patch.object(server.http.client, "HTTPSConnection")
        self.conn = self.https.start()
        self.addCleanup(self.https.stop)
        self.machine = patch.object(server.platform, "machine", return_value="x86_64")
        self.arch = self.machine.start()
        self.addCleanup(self.machine.stop)

    def test_pinned_platforms(self):
        for arch, digest in [
            ("x86_64", "8439bf43c324b0fc273e663d0b1f8926fd8f666cbd1e0fd59b35096f0e778e92"),
            ("aarch64", "2c24915b56a05effdab5898848bacfbcb625bc277b18febafc7a3aa45f87f3b0"),
        ]:
            self.arch.return_value = arch
            url, actual = server.ss_archive_spec()
            self.assertTrue(url.endswith("/v1.25.0/shadowsocks-v1.25.0." + arch + "-unknown-linux-musl.tar.xz"))
            self.assertEqual(actual, digest)
        self.arch.return_value = "unknown"
        with self.assertRaises(ValueError):
            server.ss_binary()
        self.conn.assert_not_called()

    def test_local_exact_members_only(self):
        data = archive(("ssserver", b"\x7fELFserver"), ("sslocal", b"\x7fELFclient"))
        self.file.write_bytes(data)
        with patch.dict(server.SS_ARCHIVES, {"x86_64": hashlib.sha256(data).hexdigest()}):
            self.assertEqual(server.ss_binary(self.file), b"\x7fELFserver")
            self.assertEqual(server.ss_binary(str(self.file), "sslocal"), b"\x7fELFclient")
            with self.assertRaises(ValueError):
                server.ss_binary(self.file, "../ssserver")
        self.conn.assert_not_called()

    def test_reject_paths_links_duplicates_and_bad_payload(self):
        item = ("ssserver", b"\x7fELFserver")
        for members in [
            [("../ssserver", item[1])], [("/ssserver", item[1])], [item, item],
            [("ssserver", b"not an ELF")], [("ssserver", tarfile.SYMTYPE)],
            [("ssserver", tarfile.LNKTYPE)], [("sslocal", item[1])],
        ]:
            data = archive(*members)
            self.file.write_bytes(data)
            with patch.dict(server.SS_ARCHIVES, {"x86_64": hashlib.sha256(data).hexdigest()}):
                with self.assertRaises(ValueError):
                    server.ss_binary(self.file)

    def test_download_follows_verified_https_redirect(self):
        data = archive(("ssserver", b"\x7fELFmock"))
        self.conn.return_value.getresponse.side_effect = [
            response(302, location="https://release-assets.githubusercontent.com/test?sig=fixture"),
            response(200, body=data),
        ]
        with patch.dict(server.SS_ARCHIVES, {"x86_64": hashlib.sha256(data).hexdigest()}):
            self.assertEqual(server.ss_binary(), b"\x7fELFmock")
        self.assertEqual(self.conn.call_count, 2)
        self.assertTrue(self.conn.call_args[1]["context"].check_hostname)
        self.assertGreater(self.conn.call_args[1]["timeout"], 0)

    def test_blocks_downgrades_and_third_party_redirects(self):
        for url in ("http://github.com/p", "https://github.com.evil.invalid/p", "https://github.com@localhost/"):
            self.conn.reset_mock()
            self.conn.return_value.getresponse.return_value = response(302, location=url)
            with self.assertRaises(ValueError):
                server.ss_binary()
            self.assertEqual(self.conn.call_count, 1)

    def test_both_sources_are_bounded_and_verified_before_decompression(self):
        with patch.object(server.tarfile, "open") as unpack, patch.object(server, "SS_MAX_BYTES", 64):
            for data, message in [(b"wrong digest", "SHA-256"), (b"x" * 65, "16 MiB")]:
                self.file.write_bytes(data)
                self.conn.return_value.getresponse.return_value = response(200, data)
                for src in (self.file, None):
                    with self.assertRaisesRegex(ValueError, message):
                        server.ss_binary(src)
            unpack.assert_not_called()


if __name__ == "__main__":
    unittest.main()
