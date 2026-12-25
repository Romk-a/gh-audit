"""Small DEX fixtures with real table offsets and code units."""
import json
from pathlib import Path
import struct
import tempfile
import unittest

import gh_apk_diff as apk
import gh_dex
from test_android_libs import archive
from test_apk_diff import _build_dex, _uleb128


def fixture(units):
    data = bytearray(_build_dex(["Lorg/sample/Tile;", "load", "BASE",
                                 "https://tile.example.org/path?key=private"], [0]))
    for off, name in [(0x50, 2), (0x58, 1)]:
        struct.pack_into("<II", data, off, 1, len(data))
        data.extend(struct.pack("<HHI", 0, 0, name))
    code = len(data)
    data.extend(struct.pack("<4HII", 1, 0, 0, 0, 0, len(units)))
    data.extend(struct.pack("<" + "H" * len(units), *units))
    members = len(data)
    data.extend(bytes([1, 0, 1, 0, 0, 8, 0, 8]) + _uleb128(code))
    values = len(data)
    data.extend(bytes([1, 0x17, 3]))
    struct.pack_into("<II", data, 0x60, 1, len(data))
    data.extend(struct.pack("<8I", 0, 0, 0, 0, 0, 0, members, values))
    return data


class DexTests(unittest.TestCase):
    def compare(self, units):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "app.apk"
            path.write_bytes(archive(**{"classes2.dex": fixture(units)}))
            facts = apk.extract_apk_facts(path, {"android_manifest": {}})
        libs = dict(host_classes={("org.sample.Tile", "tile.example.org"): ["maps.jar"]})
        return apk.compare_apk_to_source(facts, dict(scanned_files=1, libraries=libs))

    def test_sites_and_payloads(self):
        # Both a const operand and the array payload contain fake const-string instructions.
        result = self.compare([0x14, 0x1a, 3, 0, 0x300, 2, 2, 0, 0x1a, 3,
                               0x1a, 3, 0x1b, 3, 0, 0x0e])
        self.assertFalse(result["partial"])
        self.assertEqual(result["summary"]["defined_classes"], 1)
        sites = result["hosts"]["sites"]
        self.assertEqual([s["member"] for s in sites], ["load", "load", "BASE"])
        self.assertEqual(sites[2]["kind"], "static_field")
        self.assertEqual(sites[0]["literal_libraries"], ["maps.jar"])
        self.assertEqual(result["hosts"]["unexplained_in_apk"], ["tile.example.org"])
        self.assertNotIn("key=private", json.dumps(result))

    def test_truncated_jumbo_marks_partial(self):
        result = self.compare([0x1b, 3])
        self.assertTrue(result["partial"])
        self.assertEqual(result["hosts"]["unlocated"], ["tile.example.org"])
        self.assertEqual(result["dex_gaps"][0]["dex"], "classes2.dex")

    def test_adjacent_url_constructor_requires_matching_register(self):
        # method_id, type_id, const-string v2, invoke-direct {v0, v2}
        data = struct.pack("<HHII5H", 0, 0, 1, 0, 0x21a, 3, 0x2070, 0, 0x20)
        args = (12, len(data), (1, 0), (1, 8), ["Ljava/net/URL;", "<init>"])
        self.assertEqual(gh_dex._url_consumer(data, *args), "java.net.URL.<init>")
        self.assertIsNone(gh_dex._url_consumer(data[:-2] + bytes([0x30, 0]), *args))
