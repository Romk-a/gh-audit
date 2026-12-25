"""Tests for pure-Python DEX parsing and source-to-APK comparison."""
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

import gh_apk_diff


def _uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _build_dex(strings: list[str], type_indices: list[int]) -> bytes:
    header_size = 112
    str_ids_off = header_size
    type_ids_off = str_ids_off + len(strings) * 4
    data_off = type_ids_off + len(type_indices) * 4

    str_offs = []
    str_blob = bytearray()
    for s in strings:
        str_offs.append(data_off + len(str_blob))
        raw = s.encode("utf-8")
        str_blob.extend(_uleb128(len(s)))
        str_blob.extend(raw)
        str_blob.append(0)

    header = bytearray(header_size)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<II", header, 0x38, len(strings), str_ids_off)
    struct.pack_into("<II", header, 0x40, len(type_indices), type_ids_off)

    out = bytearray(header)
    for off in str_offs:
        out.extend(struct.pack("<I", off))
    for idx in type_indices:
        out.extend(struct.pack("<I", idx))
    out.extend(str_blob)
    return bytes(out)


class ApkDiffTests(unittest.TestCase):
    def test_parse_dex_strings_and_types(self):
        strings = [
            "Lcom/example/app/Main;",
            "Lokhttp3/OkHttpClient;",
            "Lorg/evil/HiddenPayload;",
            "https://api.example.com/v1",
            "https://evil-c2.invalid/ping",
        ]
        dex = _build_dex(strings, [0, 1, 2])
        got_s, got_t = gh_apk_diff.parse_dex_strings_and_types(dex)
        self.assertEqual(got_s, strings)
        self.assertEqual(got_t, strings[:3])

    def test_package_samples_preserve_totals(self):
        prefixes = {chr(97 + i): i + 1 for i in range(12)}
        prefixes.update({f"okhttp3.sub{i}": i for i in range(14)})
        result = gh_apk_diff.compare_apk_to_source(
            {"package_prefixes": prefixes}, {}, declared_deps=["com.squareup.okhttp3:okhttp"]
        )
        for group, omitted in (("obfuscated", 2), ("dep_namespace", 4)):
            self.assertEqual(len(result["packages"][group]), 10)
            self.assertEqual(result["packages"][group + "_truncated"], omitted)

    def test_extract_and_compare_buckets(self):
        strings = [
            "Lcom/example/app/Main;",
            "Lokhttp3/OkHttpClient;",
            "Lorg/evil/HiddenPayload;",
            "La3/b;",
            "Lorg/bouncycastle/jsse/BCSSLSocket;",
            "https://api.example.com/v1",
            "https://schemas.android.com/apk/res/android",
            "https://evil-c2.invalid/ping",
        ]
        dex = _build_dex(strings, [0, 1, 2, 3, 4])
        meta = {
            "package": "com.example.app",
            "permissions": [
                "android.permission.INTERNET",
                "android.permission.READ_SMS",
                "com.example.app.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION",
            ],
            "android_manifest": {
                "components": {
                    "activity:com.example.app.Main": {"exported": True},
                    "receiver:org.evil.BootReceiver": {"exported": True},
                }
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "test.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("classes.dex", dex)
            apk_facts = gh_apk_diff.extract_apk_facts(apk, meta)

        src_facts = {
            "scanned_files": 2,
            "source_packages": ["com.example.app"],
            "source_hosts": ["api.example.com"],
            "manifest_permissions": ["android.permission.INTERNET"],
            "source_classes": ["com.example.app.Main"],
        }
        result = gh_apk_diff.compare_apk_to_source(
            apk_facts, src_facts, declared_deps=["com.squareup.okhttp3:okhttp"]
        )
        self.assertEqual(result["status"], "review")
        self.assertEqual(result["hosts"]["source_match"], ["api.example.com"])
        self.assertEqual(result["hosts"]["boilerplate"], ["schemas.android.com"])
        self.assertEqual(result["hosts"]["unexplained_in_apk"], ["evil-c2.invalid"])
        self.assertEqual([p["prefix"] for p in result["packages"]["source_match"]], ["com.example.app"])
        self.assertEqual(
            sorted(p["prefix"] for p in result["packages"]["dep_namespace"]),
            ["okhttp3", "org.bouncycastle.jsse"],
        )
        self.assertEqual([p["prefix"] for p in result["packages"]["obfuscated"]], ["a3"])
        self.assertEqual([p["prefix"] for p in result["packages"]["unexplained_in_apk"]], ["org.evil"])
        self.assertEqual(result["permissions"]["unexplained_in_apk"], ["android.permission.READ_SMS"])
        self.assertEqual(result["exported_components"]["unexplained_in_apk"], ["receiver:org.evil.BootReceiver"])


if __name__ == "__main__":
    unittest.main()
