"""Generic HarmonyOS HAP package inspector (``module.json`` / ``main_pages.json``) and ArkTS
``.abc`` Panda MUTF-8 string-record decoder.

Policy-free by design: this module only *reads* package facts. Which strings become fuzzing
inputs, valid labels or a dictionary (stop-words, shape filters, caps, ranking) is a decision of
the fuzzer that consumes them and therefore lives in the fuzzer, not here.
"""

from __future__ import annotations

import json
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

_ASCII_STR_RE = re.compile(rb"[\x20-\x7e]+")


@dataclass
class HapMetadata:
    """Package-level facts read from a ``.hap`` archive (no dictionary or ranking applied)."""

    hap_path: Path
    bundle_name: str = ""
    ability_name: str = "EntryAbility"
    pages: list[str] = field(default_factory=list)


def extract_abc_ascii_strings(raw: bytes) -> list[str]:
    """Extract NUL-terminated Panda (.abc) MUTF-8 ASCII string records with ULEB128 length validation."""
    strings: list[str] = []
    for m in _ASCII_STR_RE.finditer(raw):
        if m.end() >= len(raw) or raw[m.end()] != 0:
            continue
        raw_bytes = m.group(0)
        if len(raw_bytes) < 2 or len(raw_bytes) > 64:
            continue
        # Validate exact 1-byte Panda MUTF-8 length prefix `(utf16_len << 1) | 1`
        # and ensure it is not embedded inside a preceding printable ASCII string.
        if len(raw_bytes) >= 17 and raw_bytes[0] == (((len(raw_bytes) - 1) << 1) | 1):
            prefix_pos = m.start()
            if prefix_pos > 0 and raw[prefix_pos - 1] >= 0x20:
                continue
            raw_bytes = raw_bytes[1:]
        elif m.start() > 0 and raw[m.start() - 1] == ((len(raw_bytes) << 1) | 1):
            prefix_pos = m.start() - 1
            if prefix_pos > 0 and raw[prefix_pos - 1] >= 0x20:
                continue
        else:
            continue
        s = raw_bytes.decode("ascii", errors="ignore").strip()
        if len(s) >= 2:
            strings.append(s)
    return strings


def iter_abc_strings(hap_path: Path, *, member_order: str = "sorted") -> Iterator[str]:
    """Yield decoded Panda string records from every ``.abc`` member of a ``.hap`` archive.

    ``member_order="sorted"`` visits members in sorted name order (the historical behaviour of
    dictionary mining); ``"archive"`` preserves the archive's own member order. Decoder output
    order inside a member is always preserved. A missing or non-ZIP path yields nothing.
    """
    hap_path = Path(hap_path)
    if not hap_path.is_file() or not zipfile.is_zipfile(hap_path):
        return
    with zipfile.ZipFile(hap_path, "r") as zf:
        names = zf.namelist()
        if member_order == "sorted":
            names = sorted(names)
        elif member_order != "archive":
            raise ValueError(f"unsupported member_order: {member_order!r}")
        for name in names:
            if name.endswith(".abc"):
                yield from extract_abc_ascii_strings(zf.read(name))


def inspect_hap(hap_path: Path) -> HapMetadata:
    """Read bundle / main-element / page-list facts from a ``.hap`` archive (tolerant of missing parts)."""
    hap_path = Path(hap_path)
    meta = HapMetadata(hap_path=hap_path)
    if not hap_path.is_file() or not zipfile.is_zipfile(hap_path):
        return meta

    with zipfile.ZipFile(hap_path, "r") as zf:
        names = sorted(zf.namelist())
        name_set = set(names)

        if "module.json" in name_set:
            try:
                mj = json.loads(zf.read("module.json").decode("utf-8", errors="ignore"))
                app_obj = mj.get("app", {}) or {}
                mod_obj = mj.get("module", {}) or {}
                meta.bundle_name = str(app_obj.get("bundleName", "") or "")
                main_el = str(mod_obj.get("mainElement", "") or "")
                if main_el:
                    meta.ability_name = main_el
                else:
                    abilities = mod_obj.get("abilities", []) or []
                    if abilities and isinstance(abilities[0], dict):
                        meta.ability_name = str(abilities[0].get("name", "EntryAbility") or "EntryAbility")
            except Exception:
                pass

        for name in names:
            if name.endswith("main_pages.json"):
                try:
                    mp = json.loads(zf.read(name).decode("utf-8", errors="ignore"))
                    src = mp.get("src", [])
                    if isinstance(src, list):
                        meta.pages = [str(p) for p in src]
                except Exception:
                    pass
    return meta
