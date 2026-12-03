#!/usr/bin/env python3
"""Executable counterexample tests for openv/research invariant fixes."""

import json
import os
import struct
import subprocess
import sys
import tempfile
import types
import unittest

RESEARCH_DIR = os.path.dirname(os.path.abspath(__file__))
OPENV_ROOT = os.path.dirname(RESEARCH_DIR)
sys.path.insert(0, RESEARCH_DIR)
os.environ.setdefault("OPENV_DUMP", "")

try:
    import capstone  # noqa: F401
    _HAS_CAPSTONE = True
except ModuleNotFoundError:
    _HAS_CAPSTONE = False
    _stub = types.ModuleType("capstone")
    _stub.CS_ARCH_X86 = 0
    _stub.CS_MODE_64 = 0

    class _MockCs:
        def __init__(self, *args, **kwargs):
            pass

        def disasm_lite(self, code, addr, count=0):
            # Minimal deterministic decoder for the exact counterexample byte sequences
            if code.startswith(b"\x48\x8d\x05\x00\x00\x00\x00"):
                return iter([(addr, 7, "lea", "rax, [rip]")])
            if code.startswith(b"\x48\x8d\x0d\x04\x00\x00\x00"):
                return iter([(addr, 7, "lea", "rcx, [rip + 4]")])
            if code.startswith(b"\x53"):
                return iter([(addr, 1, "push", "rbx")])
            if code.startswith(b"\x48\x8d\x05\x10\x00\x00\x00"):
                return iter([(addr, 7, "lea", "rax, [rip + 0x10]")])
            if code.startswith(b"\x90"):
                return iter([(addr, 1, "nop", "")])
            if code.startswith(b"\xc3"):
                return iter([(addr, 1, "ret", "")])
            return iter([])

    _stub.Cs = _MockCs
    sys.modules["capstone"] = _stub

import deob  # noqa: E402
import image  # noqa: E402


def _make_minimal_pe(sections, extra_tail=b""):
    """Build a minimal valid PE64 byte image with given (chars, va, vsz) sections."""
    pe_off = 0x80
    opt_size = 0xF0
    sec_off = pe_off + 24 + opt_size
    total_hdr = sec_off + 40 * len(sections)
    max_end = max([total_hdr] + [va + vsz for _, va, vsz in sections])
    buf = bytearray(max_end + len(extra_tail))
    struct.pack_into("<I", buf, 0x3C, pe_off)
    struct.pack_into("<H", buf, pe_off + 6, len(sections))
    struct.pack_into("<H", buf, pe_off + 20, opt_size)
    for idx, (chars, va, vsz) in enumerate(sections):
        s = sec_off + 40 * idx
        struct.pack_into("<II", buf, s + 8, vsz, va)
        struct.pack_into("<I", buf, s + 36, chars)
    if extra_tail:
        buf[max_end:] = extra_tail
    return buf


class OpenVResearchInvariantTests(unittest.TestCase):
    def test_deob_rip_zero_and_single_digit_and_cache_isolation(self):
        # 48 8d 05 00 00 00 00  (lea rax, [rip])
        # 48 8d 0d 04 00 00 00  (lea rcx, [rip + 4])
        # 53                    (push rbx)
        # 48 8d 05 10 00 00 00  (lea rax, [rip + 0x10]) -- ordinary push + lea, NOT xchg [rsp]
        # c3                    (ret)
        code1 = bytes.fromhex("488d0500000000" "488d0d04000000" "53" "488d0510000000" "c3")
        dump1 = bytearray(0x200)
        dump1[0x100 : 0x100 + len(code1)] = code1
        lines, rows = deob.deob_trace(bytes(dump1), [(0x100, 0x200)], 0x100, base=0x140000000)

        # [rip] target is 0x100 + 7 = 0x107; [rip + 4] target is 0x107 + 7 + 4 = 0x112
        self.assertEqual(rows[0][3], 0x107)
        self.assertEqual(rows[1][3], 0x112)
        # Ordinary push rbx before lea rax, [rip + ...] must NOT be dropped
        self.assertEqual(rows[2][1], "push")
        self.assertEqual(rows[2][2], "rbx")

        # _DEC_CACHE must not return stale instructions across distinct dumps/bases
        dump2 = bytearray(0x200)
        dump2[0x100 : 0x100 + 2] = bytes.fromhex("90c3")  # nop; ret
        _, rows2 = deob.deob_trace(bytes(dump2), [(0x100, 0x200)], 0x100, base=0x180000000)
        self.assertEqual(rows2[0][1], "nop")

    def test_image_clamps_sections_and_file_version_tail(self):
        # Section claims vsize=0x10000 beyond truncated buffer length 0x300
        buf = _make_minimal_pe([(0x20000020, 0x200, 0x100)])[:0x280]
        # Patch vsize to 0x10000
        struct.pack_into("<I", buf, 0x80 + 24 + 0xF0 + 8, 0x10000)
        ranges = image.text_sections(bytes(buf))
        self.assertEqual(ranges, [(0x200, len(buf))])

        # 0xFEEF04BD placed in the final 10 bytes must return None without struct.error
        tail = bytearray(10)
        struct.pack_into("<I", tail, 0, 0xFEEF04BD)
        self.assertIsNone(image.file_version(bytes(tail)))

    def test_regorder_does_not_crash_on_e8_in_last_four_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Build PE whose .text ends right at EOF and has 0xe8 at len(dump) - 2
            buf = _make_minimal_pe([(0x20000020, 0x200, 0x100)])
            # Include one valid CHUNK so regorder 'auto' finds REG:
            # 48 8d 15 disp32 | 48 b9 imm64 | e9 rel32
            chunk_off = 0x200
            reg_off = 0x250
            buf[chunk_off : chunk_off + 3] = b"\x48\x8d\x15"
            struct.pack_into("<i", buf, chunk_off + 3, 0x10)
            buf[chunk_off + 7 : chunk_off + 9] = b"\x48\xb9"
            struct.pack_into("<Q", buf, chunk_off + 9, 0x1122334455667788)
            buf[chunk_off + 17] = 0xE9
            struct.pack_into("<i", buf, chunk_off + 18, reg_off - (chunk_off + 22))
            buf[reg_off] = 0xE8
            struct.pack_into("<i", buf, reg_off + 1, 0x10)
            # Trigger bug: 0xe8 in last 4 bytes of dump
            buf[-2] = 0xE8
            dump_path = os.path.join(tmp, "test.bin")
            out_path = os.path.join(tmp, "out.json")
            with open(dump_path, "wb") as f:
                f.write(buf)
            proc = subprocess.run(
                [sys.executable, os.path.join(RESEARCH_DIR, "regorder.py"), dump_path, "auto", out_path],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)

    def test_merge_enforces_injectivity_on_addr_duplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            reg_path = os.path.join(tmp, "reg.json")
            addr_path = os.path.join(tmp, "addr.json")
            out_path = os.path.join(tmp, "merged.json")
            with open(reg_path, "w") as handle:
                json.dump({"natives": {}}, handle)
            with open(addr_path, "w") as handle:
                json.dump(
                    {
                        "natives": {
                            "0x1": {"name": "A", "ns": "NS", "hash": "0xDEAD", "handler": "0x100", "conf": "low"},
                            "0x2": {"name": "B", "ns": "NS", "hash": "0xDEAD", "handler": "0x100", "conf": "low"},
                        }
                    },
                    handle,
                )
            proc = subprocess.run(
                [sys.executable, os.path.join(RESEARCH_DIR, "merge.py"), reg_path, addr_path, out_path],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            with open(out_path) as handle:
                merged = json.load(handle)["natives"]
            hashes = [v["hash"] for v in merged.values()]
            self.assertEqual(len(hashes), len(set(hashes)))

    def test_solve_keeps_out_of_order_anchors_and_handles_missing_handler(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(OPENV_ROOT, "research/nativedb/natives.json")) as handle:
                db = json.load(handle)
            first_ns = next(iter(db))
            keys = list(db[first_ns].keys())[:2]
            u1, u2 = keys[0], keys[1]

            tsv_path = os.path.join(tmp, "natives.tsv")
            feat_path = os.path.join(tmp, "features.json")
            order_path = os.path.join(tmp, "regorder.json")
            out_path = os.path.join(tmp, "out.json")

            # Reverse order in game + an extra dead hash in regorder absent from natives.tsv
            with open(tsv_path, "w") as f:
                f.write(f"{u2}\t0x1000\n{u1}\t0x2000\n")
            with open(feat_path, "w") as handle:
                json.dump({"0x1000": {"argc": 0, "ret": None}, "0x2000": {"argc": 0, "ret": None}}, handle)
            with open(order_path, "w") as handle:
                json.dump([[u2, "0x1000"], [u1, "0x2000"], ["0xDEADBEEFCAFEBABE", "0x3000"]], handle)

            proc = subprocess.run(
                [
                    sys.executable,
                    os.path.join(RESEARCH_DIR, "solve.py"),
                    tsv_path,
                    feat_path,
                    out_path,
                    "--order",
                    order_path,
                ],
                cwd=OPENV_ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            with open(out_path) as handle:
                solved = json.load(handle)["natives"]
            self.assertIn(f"0x{int(u1, 16):016X}", solved)
            self.assertIn(f"0x{int(u2, 16):016X}", solved)


if __name__ == "__main__":
    unittest.main()
