"""Offline macOS QR interoperability check. Run python3 -B tests/qr_check.py."""
import base64
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

spec = importlib.util.spec_from_file_location("zip_memory", Path(__file__).with_name("zip_memory.py").resolve())
zip_memory = importlib.util.module_from_spec(spec)
spec.loader.exec_module(zip_memory)
server = zip_memory.server

# Pass only the decrypted PNG bytes over stdin. Apple's Vision framework has
# no access to the expected strings or to the application's QR encoder.
DECODER = r"""
import Foundation
import Vision

let input = FileHandle.standardInput.readDataToEndOfFile()
let images = try JSONDecoder().decode([Data].self, from: input)
var payloads = [String]()
for (i, image) in images.enumerated() {
    let scan = VNDetectBarcodesRequest()
    scan.symbologies = [.qr]
    try VNImageRequestHandler(data: image, options: [:]).perform([scan])
    guard let results = scan.results, results.count == 1, let value = results.first?.payloadStringValue else {
        FileHandle.standardError.write(Data("Expected one readable QR in case \(i).\n".utf8))
        exit(1)
    }
    payloads.append(value)
}
FileHandle.standardOutput.write(try JSONEncoder().encode(payloads))
"""


@unittest.skipUnless(sys.platform == "darwin", "requires macOS Vision and Swift")
class ShadowrocketQR(unittest.TestCase):
    def test_decoded_png_matches_decrypted_text(self):
        images, expected = [], []
        endpoints = [("203.0.113.14", 8388), ("192.0.2.25", 65535),
                     ("2001:db8::2", 18443), ("2001:db8:abcd:1234:5678:abcd:1234:5678", 1024)]
        for i, (host, port) in enumerate(endpoints):
            # Each synthetic 32-byte key encodes to a distinct string containing +, / and =.
            raw = bytes([251, 255, 255]) + bytes([i * 83]) * 29
            password = base64.b64encode(raw).decode("ascii")
            self.assertTrue(set("+/=").issubset(password))
            uri = server.import_uri(server.authority(host, 2222), server.WIRE_PREFIX + bytes(32))
            files = server.client_files(uri, host, server.ss_config(host, port, password))
            blob = server.encrypted_zip(files, zip_memory.PASSWORD)
            recovered = zip_memory.read_memory(blob, zip_memory.PASSWORD)
            png, text = recovered["shadowrocket.png"], recovered["shadowrocket.txt"]
            self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
            self.assertTrue(text.endswith(b"\n") and text.count(b"\n") == 1)
            images.append(base64.b64encode(png).decode("ascii"))
            expected.append(text[:-1])

        proc = subprocess.run(["/usr/bin/swift", "-e", DECODER], input=json.dumps(images).encode(),
                              stdout=subprocess.PIPE, check=True, timeout=90)
        decoded = json.loads(proc.stdout)
        self.assertEqual(len(decoded), len(endpoints))
        for endpoint, value, text in zip(endpoints, decoded, expected):
            with self.subTest(endpoint=endpoint):
                self.assertEqual(value.encode("utf-8"), text)


if __name__ == "__main__":
    unittest.main()
