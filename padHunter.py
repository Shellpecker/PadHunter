#!/usr/bin/env python3
"""
pad_hunter.py — hunt for long-NOP-style padding patterns and coalesce adjacent hits into regions.

Default search pattern matches what you showed:
  66 66 2E 0F 1F 84 00 00 00 00   (10 bytes)

Coalescing merges consecutive hits only if the bytes *between* them are "padding-ish"
(configurable via --gap-bytes), so it won't merge across real code.

NEW:
  --expand-nops  Expand each coalesced region outward to include adjacent known x86 NOP encodings
                (e.g., 0F 1F 80 00 00 00 00 before/after the pattern run).
"""

import argparse
import os
import sys
from dataclasses import dataclass
from typing import List, Optional, Tuple


def detect_format(path: str) -> str:
    with open(path, "rb") as f:
        magic = f.read(4)
    if magic[:2] == b"MZ":
        return "PE"
    if magic == b"\x7fELF":
        return "ELF"
    return "RAW"


def try_get_pe_exec_sections(path: str) -> Optional[List[Tuple[str, int, bytes]]]:
    try:
        import pefile  # type: ignore
    except Exception:
        return None

    pe = pefile.PE(path, fast_load=False)
    IMAGE_SCN_MEM_EXECUTE = 0x20000000

    out: List[Tuple[str, int, bytes]] = []
    for s in pe.sections:
        if (s.Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0:
            continue
        name = s.Name.rstrip(b"\x00").decode(errors="replace")
        out.append((name, int(s.PointerToRawData), s.get_data()))
    return out


def try_get_elf_exec_sections(path: str) -> Optional[List[Tuple[str, int, bytes]]]:
    try:
        from elftools.elf.elffile import ELFFile  # type: ignore
    except Exception:
        return None

    out: List[Tuple[str, int, bytes]] = []
    with open(path, "rb") as f:
        elf = ELFFile(f)
        for sec in elf.iter_sections():
            if (sec["sh_flags"] & 0x4) == 0:  # SHF_EXECINSTR
                continue
            out.append((sec.name, int(sec["sh_offset"]), sec.data()))
    return out


def find_pattern_offsets(base_off: int, data: bytes, pattern: bytes) -> List[int]:
    hits: List[int] = []
    start = 0
    while True:
        idx = data.find(pattern, start)
        if idx == -1:
            break
        hits.append(base_off + idx)
        start = idx + 1
    return hits


@dataclass
class Region:
    start: int
    end: int  # exclusive
    hits: int
    sec_name: str

    @property
    def size(self) -> int:
        return self.end - self.start


def gap_is_allowed(file_bytes: bytes, gap_start: int, gap_end: int, allowed: set[int]) -> bool:
    if gap_end <= gap_start:
        return True
    return all(b in allowed for b in file_bytes[gap_start:gap_end])


def coalesce_hits_strict_gap(
    hits: List[Tuple[int, str]],
    pat_len: int,
    max_gap: int,
    file_bytes: bytes,
    allowed_gap_bytes: set[int],
) -> List[Region]:
    if not hits:
        return []

    regions: List[Region] = []

    cur_start, cur_sec = hits[0]
    cur_end = cur_start + pat_len
    cur_hits = 1

    for off, sec in hits[1:]:
        if sec != cur_sec:
            regions.append(Region(cur_start, cur_end, cur_hits, cur_sec))
            cur_start, cur_sec = off, sec
            cur_end = off + pat_len
            cur_hits = 1
            continue

        if off <= cur_end + max_gap and gap_is_allowed(file_bytes, cur_end, off, allowed_gap_bytes):
            cur_end = max(cur_end, off + pat_len)
            cur_hits += 1
        else:
            regions.append(Region(cur_start, cur_end, cur_hits, cur_sec))
            cur_start = off
            cur_end = off + pat_len
            cur_hits = 1

    regions.append(Region(cur_start, cur_end, cur_hits, cur_sec))
    return regions


# ---------------- x86 NOP expansion ----------------

# Curated NOP byte sequences (common compiler/emitter forms).
# We include the ones you showed, plus standard Intel long-NOP patterns.
KNOWN_NOPS = [
    bytes.fromhex("90"),                                  # 1
    bytes.fromhex("66 90"),                               # 2
    bytes.fromhex("0f 1f 00"),                            # 3
    bytes.fromhex("0f 1f 40 00"),                         # 4
    bytes.fromhex("0f 1f 44 00 00"),                      # 5
    bytes.fromhex("66 0f 1f 44 00 00"),                   # 6
    bytes.fromhex("0f 1f 80 00 00 00 00"),                # 7  <-- your example at 0x37a42
    bytes.fromhex("0f 1f 84 00 00 00 00 00"),             # 8
    bytes.fromhex("66 0f 1f 84 00 00 00 00 00"),          # 9
    bytes.fromhex("66 2e 0f 1f 84 00 00 00 00"),          # 9 (with CS prefix)
    bytes.fromhex("66 66 2e 0f 1f 84 00 00 00 00"),       # 10 <-- your main pattern
]

# Precompute lengths for faster matching
KNOWN_NOPS_BY_LEN = {}
for seq in KNOWN_NOPS:
    KNOWN_NOPS_BY_LEN.setdefault(len(seq), []).append(seq)
NOP_LENS_DESC = sorted(KNOWN_NOPS_BY_LEN.keys(), reverse=True)


def match_nop_at(buf: bytes, pos: int) -> int:
    """If a known NOP starts at pos, return its length else 0. Prefer longest match."""
    n = len(buf)
    for L in NOP_LENS_DESC:
        if pos + L > n:
            continue
        chunk = buf[pos:pos + L]
        for seq in KNOWN_NOPS_BY_LEN[L]:
            if chunk == seq:
                return L
    return 0


def match_nop_ending_at(buf: bytes, end_pos: int) -> int:
    """
    If a known NOP ends exactly at end_pos (exclusive), return its length else 0.
    Prefer longest match.
    """
    for L in NOP_LENS_DESC:
        start = end_pos - L
        if start < 0:
            continue
        if buf[start:end_pos] in KNOWN_NOPS_BY_LEN[L]:
            return L
    return 0


def expand_region_with_nops(file_bytes: bytes, start: int, end: int) -> Tuple[int, int]:
    """
    Expand [start,end) backward/forward to include adjacent known NOP encodings.
    Stops at first non-matching boundary. Does NOT scan arbitrarily; only exact boundaries.
    """
    # Expand backward
    while True:
        L = match_nop_ending_at(file_bytes, start)
        if L <= 0:
            break
        start -= L

    # Expand forward
    while True:
        L = match_nop_at(file_bytes, end)
        if L <= 0:
            break
        end += L

    return start, end


# ---------------- Main ----------------

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("binary", help="Path to binary")

    ap.add_argument(
        "--pattern",
        default="66662e0f1f8400000000",
        help="Hex pattern (default: 66662e0f1f8400000000)",
    )
    ap.add_argument("--max-gap", type=int, default=16, help="Max gap to consider merging (default: 16)")
    ap.add_argument("--min-region", type=int, default=0, help="Only show regions size >= N (default: 0)")
    ap.add_argument("--no-hit-list", action="store_true", help="Don't print individual hit offsets")

    ap.add_argument(
        "--gap-bytes",
        default="00,90,cc,66,2e,0f,1f,84",
        help="Comma-separated hex bytes allowed in the gap when merging (default includes NOP-ish bytes)",
    )

    ap.add_argument(
        "--expand-nops",
        action="store_true",
        help="Expand coalesced regions to include adjacent known x86 NOP encodings",
    )

    args = ap.parse_args()

    if not os.path.isfile(args.binary):
        print(f"[-] Not a file: {args.binary}", file=sys.stderr)
        sys.exit(1)

    with open(args.binary, "rb") as f:
        file_bytes = f.read()

    try:
        pattern = bytes.fromhex(args.pattern.strip())
    except ValueError:
        print(f"[-] Invalid hex in --pattern: {args.pattern!r}", file=sys.stderr)
        sys.exit(1)

    try:
        allowed_gap_bytes = {int(x, 16) for x in args.gap_bytes.split(",") if x.strip()}
    except ValueError:
        print("[-] Bad --gap-bytes. Example: --gap-bytes 00,90,cc,66", file=sys.stderr)
        sys.exit(1)

    fmt = detect_format(args.binary)

    sections: Optional[List[Tuple[str, int, bytes]]] = None
    if fmt == "PE":
        sections = try_get_pe_exec_sections(args.binary)
        if sections is None:
            print("[!] PE detected but 'pefile' not installed; scanning whole file.")
    elif fmt == "ELF":
        sections = try_get_elf_exec_sections(args.binary)
        if sections is None:
            print("[!] ELF detected but 'pyelftools' not installed; scanning whole file.")

    if sections is None:
        sections = [("FILE", 0, file_bytes)]

    all_hits: List[Tuple[int, str]] = []
    for name, base, data in sections:
        for off in find_pattern_offsets(base, data, pattern):
            all_hits.append((off, name))
    all_hits.sort(key=lambda x: x[0])

    print(f"[+] Format: {fmt}")
    print(f"[+] Pattern: {pattern.hex()} (len={len(pattern)})")
    print(f"[+] Hit count: {len(all_hits)}")

    if not all_hits:
        return

    if not args.no_hit_list:
        print("\n[+] Individual hits:")
        for off, sec in all_hits:
            print(f"    0x{off:08X}  {sec}")

    regions = coalesce_hits_strict_gap(
        all_hits, len(pattern), args.max_gap, file_bytes, allowed_gap_bytes
    )

    # Optional expansion to include adjacent NOPs of other forms
    if args.expand_nops:
        expanded: List[Region] = []
        for r in regions:
            s, e = expand_region_with_nops(file_bytes, r.start, r.end)
            expanded.append(Region(s, e, r.hits, r.sec_name))
        regions = expanded

        # After expansion, merge overlaps/adjacent (expansion can cause touching ranges)
        regions.sort(key=lambda r: (r.sec_name, r.start))
        merged: List[Region] = []
        for r in regions:
            if not merged:
                merged.append(r)
                continue
            last = merged[-1]
            if r.sec_name == last.sec_name and r.start <= last.end:
                # merge overlap/touch
                last.end = max(last.end, r.end)
                last.hits += r.hits
            else:
                merged.append(r)
        regions = merged

    # Filter + sort by size desc
    regions = [r for r in regions if r.size >= args.min_region]
    regions.sort(key=lambda r: (r.size, r.hits), reverse=True)

    print(f"\n[+] Coalesced regions sorted by size "
          f"(max_gap={args.max_gap}, min_region={args.min_region}, expand_nops={args.expand_nops}): {len(regions)}")
    print("    Size   Hits  Start        End          Section")
    for r in regions:
        print(f"    {r.size:6d}  {r.hits:4d}  0x{r.start:08X}  0x{r.end:08X}  {r.sec_name}")


if __name__ == "__main__":
    main()
