"""Generic HarmonyOS HAP package inspector & ArkTS `.abc` Panda MUTF-8 string-pool reader."""

from __future__ import annotations

import json
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

_ASCII_STR_RE = re.compile(rb"[\x20-\x7e]+")
_NUMERIC_CODE_RE = re.compile(r"^[0-9]{3,12}$")
_TOKEN_CODE_RE = re.compile(r"^[A-Z][A-Z0-9_-]{3,19}$")
_ALNUM_MIX_RE = re.compile(r"^(?=.*[A-Za-z])(?=.*[0-9])[A-Za-z][A-Za-z0-9_-]{3,20}$")
_BRAND_ACRONYM_RE = re.compile(r"^[A-Z][a-z]{2,14}[A-Z]{2,4}$")

_FRAMEWORK_STOPWORDS: frozenset[str] = frozenset({
    "UTF-8", "UTF8", "HTTP", "HTTPS", "JSON", "HTML", "MIME", "RGBA", "ARGB",
    "TRUE", "FALSE", "NULL", "NONE", "NAN", "AUTO", "BOLD", "NORMAL",
    "OHOS", "ARKUI", "ARKTS", "VIEWPU", "ENTRY", "INDEX", "MAIN", "PAGE", "PAGES",
    "TEXT", "BUTTON", "COLUMN", "ROW", "STACK", "SCROLL", "LIST", "GRID",
    "TOGGLE", "SWITCH", "CHECKBOX", "RADIO", "SLIDER", "IMAGE", "SPAN",
    "ERROR", "TYPEERROR", "RANGEERROR", "SYNTAXERROR", "REFERENCEERROR",
    "DEFAULT", "UNKNOWN", "SUCCESS", "FAILED", "OK", "CANCEL",
})

_WIDGET_ID_PREFIXES: tuple[str, ...] = (
    "btn_", "tgl_", "inp_", "txt_", "dist_", "chk_", "sw_", "tab_", "nav_", "lbl_", "img_",
)


@dataclass
class HapMetadata:
    hap_path: Path
    bundle_name: str = ""
    ability_name: str = "EntryAbility"
    pages: list[str] = field(default_factory=list)
    valid_texts: list[str] = field(default_factory=list)
    input_strings: list[str] = field(default_factory=list)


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


def inspect_hap(hap_path: Path) -> HapMetadata:
    """Inspect a HarmonyOS `.hap` archive and extract metadata + generic string dictionaries."""
    hap_path = Path(hap_path)
    meta = HapMetadata(hap_path=hap_path)
    if not hap_path.is_file() or not zipfile.is_zipfile(hap_path):
        return meta

    valid_set: set[str] = set()
    numeric_inputs: list[str] = []
    token_inputs: list[str] = []
    alnum_inputs: list[str] = []
    seen_inputs: set[str] = set()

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

        for name in names:
            if not name.endswith(".abc"):
                continue
            for s in extract_abc_ascii_strings(zf.read(name)):
                if 2 <= len(s) <= 40 and not s.startswith(("L", "@", "/", "ets/", "entry/", "pages/")):
                    if " " in s or s[0].isupper():
                        valid_set.add(s)

                if s in seen_inputs or s.upper() in _FRAMEWORK_STOPWORDS:
                    continue
                if s.lower().startswith(_WIDGET_ID_PREFIXES):
                    continue
                if any(ch in s for ch in ("/", ".", ":", "(", ")", "{", "}", "[", "]", ";", "=", " ", "%", "@")):
                    continue

                if _TOKEN_CODE_RE.match(s) and ("_" in s or any(c.isdigit() for c in s)):
                    token_inputs.append(s)
                    seen_inputs.add(s)
                elif _NUMERIC_CODE_RE.match(s) and len(s) >= 3:
                    numeric_inputs.append(s)
                    seen_inputs.add(s)
                elif _ALNUM_MIX_RE.match(s) and not s[0].islower():
                    alnum_inputs.append(s)
                    seen_inputs.add(s)
                elif _BRAND_ACRONYM_RE.match(s):
                    alnum_inputs.append(s)
                    seen_inputs.add(s)

    meta.input_strings = (token_inputs + numeric_inputs + alnum_inputs)[:64]
    meta.valid_texts = sorted(valid_set)[:512]
    return meta
