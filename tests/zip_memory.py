"""Offline ZIP tests. All inputs and archive contents are synthetic and in memory."""
import ctypes as c
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
import zipfile

PROJECT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("deployment", PROJECT / "deploy-server.py")
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)

FILES = {"fscc.txt": b"fictional entry\x00after nul",
         "shadowsocks.json": b'{"fixture":"not-a-real-node"}',
         "surge.conf": b"synthetic line\n" * 500}
PASSWORD = "fake-test-only-passphrase"


def read_memory(payload, password):
    """Use libarchive's read API. Never extract file paths or run a utility."""
    lib = server._zip_library()
    p, n = c.c_void_p, c.c_int
    for symbol, result, args in (
        ("archive_read_new", p, []),
        ("archive_read_support_format_zip", n, [p]),
        ("archive_read_add_passphrase", n, [p, c.c_char_p]),
        ("archive_read_open_memory", n, [p, p, c.c_size_t]),
        ("archive_read_next_header", n, [p, c.POINTER(p)]),
        ("archive_entry_pathname", c.c_char_p, [p]),
        ("archive_entry_is_encrypted", n, [p]),
        ("archive_read_data", c.c_ssize_t, [p, p, c.c_size_t]),
        ("archive_read_close", n, [p]),
        ("archive_read_free", n, [p]),
    ):
        fn = getattr(lib, symbol)
        fn.restype, fn.argtypes = result, args

    def check(status):
        if status != 0:
            raise RuntimeError("test ZIP reader returned {}".format(status))

    source = c.create_string_buffer(payload)
    buf, entry, files = c.create_string_buffer(4096), p(), {}
    reader = lib.archive_read_new()
    if not reader:
        raise RuntimeError("libarchive reader unavailable")
    try:
        check(lib.archive_read_support_format_zip(reader))
        check(lib.archive_read_add_passphrase(reader, password.encode("utf-8")))
        check(lib.archive_read_open_memory(reader, source, len(payload)))
        while True:
            status = lib.archive_read_next_header(reader, c.byref(entry))
            if status == 1:  # ARCHIVE_EOF
                break
            check(status)
            if lib.archive_entry_is_encrypted(entry) != 1:
                raise AssertionError("unencrypted ZIP member")
            name = lib.archive_entry_pathname(entry).decode("ascii")
            contents = bytearray()
            while True:
                count = lib.archive_read_data(reader, buf, len(buf))
                if count < 0:
                    raise ValueError("test member decryption failed")
                if not count:
                    break
                contents.extend(buf[:count])
            files[name] = bytes(contents)
        check(lib.archive_read_close(reader))
    finally:
        check(lib.archive_read_free(reader))
    return files


class EncryptedZipTest(unittest.TestCase):
    def test_real_aes256_round_trip(self):
        payload = server.encrypted_zip(FILES, PASSWORD)
        self.assertIsInstance(payload, bytes)
        self.assertNotIn(PASSWORD.encode(), payload)
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            self.assertCountEqual(archive.namelist(), FILES)
            for item in archive.infolist():
                self.assertEqual(item.external_attr >> 16, 0o100600)
                self.assertEqual(item.flag_bits & 1, 1)
                self.assertEqual(item.compress_type, 99)
                self.assertIn(b"AE\x03", item.extra)
                self.assertNotIn(FILES[item.filename], payload)
        self.assertEqual(read_memory(payload, PASSWORD), FILES)
        with self.assertRaisesRegex(ValueError, "decryption failed"):
            read_memory(payload, "wrong-test-password")

    def test_missing_dependency_or_api_never_falls_back(self):
        with patch.object(server.ctypes, "CDLL", side_effect=OSError("not installed")):
            with self.assertRaisesRegex(RuntimeError, "libarchive"):
                server.encrypted_zip(FILES, PASSWORD)
        with patch.object(server.ctypes, "CDLL", return_value=object()):
            with self.assertRaisesRegex(RuntimeError, "libarchive"):
                server.encrypted_zip(FILES, PASSWORD)

    def test_reject_library_warning_short_write_or_close_failure(self):
        for operation, status in [("archive_write_set_options", -20),
                                  ("archive_write_set_passphrase", -25),
                                  ("archive_write_data", 1), ("archive_write_close", -30)]:
            lib = Mock()
            for name in ("set_format_zip", "set_options", "set_passphrase", "set_bytes_per_block",
                         "open_memory", "header", "finish_entry", "close", "free"):
                getattr(lib, "archive_write_" + name).return_value = 0
            lib.archive_write_data.side_effect = lambda _, data, size: size
            getattr(lib, operation).side_effect = None
            getattr(lib, operation).return_value = status
            with self.subTest(operation=operation), patch.object(server, "_zip_library", return_value=lib):
                with self.assertRaises(RuntimeError) as caught:
                    server.encrypted_zip(FILES, PASSWORD)
                self.assertNotIn(PASSWORD, str(caught.exception))
                lib.archive_write_free.assert_called_once_with(lib.archive_write_new.return_value)

    def test_reject_fake_success_with_unencrypted_members(self):
        lib = server._zip_library()
        options = lib.archive_write_set_options
        with patch.object(server, "_zip_library", return_value=lib), \
                patch.object(lib, "archive_write_set_options",
                             side_effect=lambda writer, _: options(writer, b"zip:compression=store")):
            with self.assertRaises(RuntimeError):
                server.encrypted_zip(FILES, PASSWORD)

    def test_invalid_input_rejected_before_loading_library(self):
        with patch.object(server, "_zip_library") as library:
            for name in ("../fscc.txt", "/root", "a/b", "a\\b", "c:foo", "a\nb", "a\x00b", "."):
                with self.assertRaises(ValueError):
                    server.encrypted_zip({name: b"fake"}, PASSWORD)
            for password in ("", "nul\x00suffix", "new\nline"):
                with self.assertRaises(ValueError):
                    server.encrypted_zip(FILES, password)
            library.assert_not_called()


if __name__ == "__main__":
    unittest.main()
