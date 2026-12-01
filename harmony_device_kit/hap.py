from __future__ import annotations

import json
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

_ASCII_STR_RE = re.compile(rb"[\x20-\x7e]+")
_TRAILING_COMMA_RE = re.compile(r",\s*([}\]])")


def _strip_json5_comments(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    quote = ""
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                in_str = False
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = True
            quote = ch
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] not in ("\n", "\r"):
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def parse_json5(text: str) -> dict:
    cleaned = _strip_json5_comments(text)
    cleaned = _TRAILING_COMMA_RE.sub(r"\1", cleaned)
    data = json.loads(cleaned)
    return data if isinstance(data, dict) else {}


@dataclass
class HapMetadata:
    hap_path: Path
    bundle_name: str = ""
    ability_name: str = "EntryAbility"
    pages: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class HapManifest:
    source_path: Path
    bundle_name: str
    ability_name: str
    module_name: str
    module_type: str
    raw_app: dict
    raw_module: dict
    abilities: tuple[dict, ...] = ()
    extension_abilities: tuple[dict, ...] = ()
    request_permissions: tuple[str, ...] = ()
    pages: tuple[str, ...] = ()
    profiles: dict[str, dict] = field(default_factory=dict)


def extract_abc_ascii_strings(raw: bytes) -> list[str]:
    strings: list[str] = []
    for m in _ASCII_STR_RE.finditer(raw):
        if m.end() >= len(raw) or raw[m.end()] != 0:
            continue
        raw_bytes = m.group(0)
        if len(raw_bytes) < 2 or len(raw_bytes) > 64:
            continue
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


def _resolve_entry_hap(path: Path) -> Path:
    path = Path(path)
    if not path.is_dir():
        return path
    haps = sorted(p for p in path.iterdir() if p.is_file() and p.suffix == ".hap")
    if not haps:
        return path
    for cand in haps:
        if zipfile.is_zipfile(cand):
            try:
                with zipfile.ZipFile(cand, "r") as zf:
                    if "module.json" in zf.namelist():
                        mj = json.loads(zf.read("module.json").decode("utf-8", errors="ignore"))
                        if str((mj.get("module") or {}).get("type", "")) == "entry":
                            return cand
            except Exception:
                pass
    return haps[0]


def list_abc_members(hap_path: Path, *, member_order: str = "sorted") -> list[str]:
    hap_path = _resolve_entry_hap(hap_path)
    if not hap_path.is_file() or not zipfile.is_zipfile(hap_path):
        return []
    with zipfile.ZipFile(hap_path, "r") as zf:
        names = [n for n in zf.namelist() if n.endswith(".abc")]
        if member_order == "sorted":
            return sorted(names)
        if member_order == "archive":
            return names
        raise ValueError(f"unsupported member_order: {member_order!r}")


def read_abc_member(hap_path: Path, member_name: str) -> bytes:
    with zipfile.ZipFile(_resolve_entry_hap(hap_path), "r") as zf:
        return zf.read(member_name)


def iter_abc_strings(hap_path: Path, *, member_order: str = "sorted") -> Iterator[str]:
    hap_path = _resolve_entry_hap(hap_path)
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


def _resolve_main_ability(mod_obj: dict, abilities: list[dict]) -> str:
    main_el = str(mod_obj.get("mainElement", "") or "")
    if main_el:
        return main_el
    for ab in abilities:
        if isinstance(ab, dict) and ab.get("name"):
            return str(ab["name"])
    return "EntryAbility"


def _extract_permissions(mod_obj: dict) -> tuple[str, ...]:
    perms: list[str] = []
    for item in mod_obj.get("requestPermissions", []) or []:
        if isinstance(item, dict) and item.get("name"):
            perms.append(str(item["name"]))
        elif isinstance(item, str) and item:
            perms.append(item)
    return tuple(perms)


def read_hap_manifest(hap_path: Path, *, strict: bool = True) -> HapManifest:
    hap_path = _resolve_entry_hap(hap_path)
    if strict and (not hap_path.is_file() or not zipfile.is_zipfile(hap_path)):
        raise FileNotFoundError(f"invalid HAP archive: {hap_path}")
    with zipfile.ZipFile(hap_path, "r") as zf:
        names = zf.namelist()
        if "module.json" not in names:
            if strict:
                raise KeyError(f"module.json missing in {hap_path}")
            return HapManifest(hap_path, "", "EntryAbility", "", "entry", {}, {})
        mj = json.loads(zf.read("module.json").decode("utf-8", errors="ignore"))
        app_obj = mj.get("app", {}) or {}
        mod_obj = mj.get("module", {}) or {}
        if "AppScope/app.json5" in names:
            try:
                app_scope = parse_json5(zf.read("AppScope/app.json5").decode("utf-8", errors="ignore"))
                merged_app = dict(app_scope.get("app", {}) or {})
                merged_app.update(app_obj)
                app_obj = merged_app
            except Exception:
                if strict:
                    raise
        abilities = tuple(a for a in (mod_obj.get("abilities", []) or []) if isinstance(a, dict))
        ext_abilities = tuple(a for a in (mod_obj.get("extensionAbilities", []) or []) if isinstance(a, dict))
        profiles: dict[str, dict] = {}
        pages: list[str] = []
        pages_ref = str(mod_obj.get("pages", "") or "")
        profile_target = pages_ref.split(":", 1)[1] + ".json" if pages_ref.startswith("$profile:") else "main_pages.json"
        for name in names:
            if name.endswith(".json") and "/profile/" in name:
                try:
                    pdata = json.loads(zf.read(name).decode("utf-8", errors="ignore"))
                    if isinstance(pdata, dict):
                        profiles[name] = pdata
                        if name.endswith(profile_target) or name.endswith("main_pages.json"):
                            src = pdata.get("src", [])
                            if isinstance(src, list):
                                for p in src:
                                    sp = str(p)
                                    if sp not in pages:
                                        pages.append(sp)
                except Exception:
                    if strict:
                        raise
        return HapManifest(
            source_path=hap_path,
            bundle_name=str(app_obj.get("bundleName", "") or ""),
            ability_name=_resolve_main_ability(mod_obj, list(abilities)),
            module_name=str(mod_obj.get("name", "") or "entry"),
            module_type=str(mod_obj.get("type", "") or "entry"),
            raw_app=app_obj,
            raw_module=mod_obj,
            abilities=abilities,
            extension_abilities=ext_abilities,
            request_permissions=_extract_permissions(mod_obj),
            pages=tuple(pages),
            profiles=profiles,
        )


def read_project_manifest(project_dir: Path) -> HapManifest:
    project_dir = Path(project_dir)
    app_obj: dict = {}
    app_json5 = project_dir / "AppScope" / "app.json5"
    if app_json5.is_file():
        app_obj = parse_json5(app_json5.read_text(encoding="utf-8", errors="ignore")).get("app", {}) or {}

    mod_candidates = [
        project_dir / "entry" / "src" / "main" / "module.json5",
        project_dir / "entry" / "src" / "main" / "module.json",
        project_dir / "src" / "main" / "module.json5",
        project_dir / "src" / "main" / "module.json",
        project_dir / "module.json5",
        project_dir / "module.json",
    ]
    mod_file = next((p for p in mod_candidates if p.is_file()), None)
    if mod_file is None:
        for p in sorted(project_dir.rglob("module.json*")):
            if p.is_file():
                mod_file = p
                break
    if mod_file is None:
        raise FileNotFoundError(f"No module.json5 or module.json found under {project_dir}")
    mj = parse_json5(mod_file.read_text(encoding="utf-8", errors="ignore"))
    if isinstance(mj.get("app"), dict):
        merged = dict(app_obj)
        merged.update(mj["app"])
        app_obj = merged
    mod_obj = mj.get("module", {}) or {}
    abilities = tuple(a for a in (mod_obj.get("abilities", []) or []) if isinstance(a, dict))
    ext_abilities = tuple(a for a in (mod_obj.get("extensionAbilities", []) or []) if isinstance(a, dict))

    pages: list[str] = []
    profiles: dict[str, dict] = {}
    pages_ref = str(mod_obj.get("pages", "") or "")
    profile_stem = pages_ref.split(":", 1)[1] if pages_ref.startswith("$profile:") else "main_pages"
    search_dir = mod_file.parent / "resources" / "base" / "profile"
    if search_dir.is_dir():
        for prof in sorted(search_dir.glob("*.json")):
            try:
                pdata = parse_json5(prof.read_text(encoding="utf-8", errors="ignore"))
                profiles[prof.name] = pdata
                if prof.stem in (profile_stem, "main_pages") and isinstance(pdata.get("src"), list):
                    for p in pdata["src"]:
                        sp = str(p)
                        if sp not in pages:
                            pages.append(sp)
            except Exception:
                pass
    return HapManifest(
        source_path=project_dir,
        bundle_name=str(app_obj.get("bundleName", "") or ""),
        ability_name=_resolve_main_ability(mod_obj, list(abilities)),
        module_name=str(mod_obj.get("name", "") or "entry"),
        module_type=str(mod_obj.get("type", "") or "entry"),
        raw_app=app_obj,
        raw_module=mod_obj,
        abilities=abilities,
        extension_abilities=ext_abilities,
        request_permissions=_extract_permissions(mod_obj),
        pages=tuple(pages),
        profiles=profiles,
    )


def inspect_hap(hap_path: Path) -> HapMetadata:
    orig_path = Path(hap_path)
    resolved = _resolve_entry_hap(orig_path)
    meta = HapMetadata(hap_path=orig_path)
    if not resolved.is_file() or not zipfile.is_zipfile(resolved):
        return meta
    try:
        manifest = read_hap_manifest(resolved, strict=False)
        meta.bundle_name = manifest.bundle_name
        meta.ability_name = manifest.ability_name
        meta.pages = list(manifest.pages)
    except Exception:
        pass
    return meta
