from __future__ import annotations

import re
from dataclasses import dataclass

FAULTLOG_DIR = "/data/log/faultlog/faultlogger"
FAULTLOG_TEMP_DIR = "/data/log/faultlog/temp"
FAULTLOG_DIRS = (FAULTLOG_DIR, FAULTLOG_TEMP_DIR)

_HEX_ADDR_RE = re.compile(r"0x[0-9a-fA-F]+")
_PID_TID_RE = re.compile(r"\b(pid|tid|uid)[=:]\s*\d+\b", re.IGNORECASE)
_NATIVE_FRAME_RE = re.compile(r"^#\d+\s+pc\s+([0-9a-fA-F]+)\s+(.+)$")
_CAUSED_BY_RE = re.compile(r"^Caused by:\s*([A-Za-z0-9_.$]+)(?:\s*:.*)?$")
_SIGNAL_ADDR_RE = re.compile(r"@0x[0-9a-fA-F]+.*$")
_SYMBOL_OFFSET_RE = re.compile(r"\+(?:0[xX][0-9A-Fa-f]+|[0-9]+)\)$")
_NUMBERED_ARKTS_FRAME_RE = re.compile(r"^#\d+\s+(at\s+.*)$")
_COMPLETE_ARKTS_FRAME_RE = re.compile(
    r"^at\s+\S+.*\(\s*(?:[^():]+\.(?:ets|ts|js|abc|mjs|cjs):\d+(?::\d+)?|0x[0-9a-fA-F]+|native|unknown)\s*\)\s*$"
)
_UNCLOSED_ARKTS_FRAME_RE = re.compile(r"^at\s+(?:<anonymous>|[A-Za-z0-9_.$]+)(?:\s+[A-Za-z0-9_.-]+)?\s*\([^()]*$")
_FRAME_PREFIX_RE = re.compile(r"^(?:at\s+|#)")
_HILOG_APPKIT_RE = re.compile(
    r"^\s*(\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3})\s+(\d+)\s+(\d+)\s+[A-Z]\s+[A-Za-z0-9]+/([^/\s]+)/AppKit:\s?(.*)$"
)
_POST_STACK_RE = re.compile(
    r"^(?:HybridStack:|NativeStack:|SubmitterStacktrace:|========SubmitterStacktrace========|"
    r"Other thread info:|Registers:|Memory near registers:|Maps:|OpenFiles:|HiLog:|EventLog:)",
    re.MULTILINE,
)


def bundle_matches_module(module: str, bundle: str) -> bool:
    m = module.strip()
    return bool(m) and (m == bundle or m.startswith(bundle + ":"))


def matches_bundle_faultlog(filename: str, bundle_name: str) -> bool:
    if not bundle_name:
        return True
    return (
        f"-{bundle_name}-" in filename
        or f"_{bundle_name}_" in filename
        or f"-{bundle_name}:" in filename
        or f"_{bundle_name}:" in filename
        or filename.endswith(f"-{bundle_name}")
        or filename.endswith(f"-{bundle_name}.log")
        or filename.endswith(f"-{bundle_name}.txt")
    )


def normalize_error_name(error_name: str) -> str:
    s = error_name.strip()
    s = _SIGNAL_ADDR_RE.sub("", s).strip()
    s = _HEX_ADDR_RE.sub("0xADDR", s)
    return s


def _strip_symbol_offset(location: str) -> str:
    if not _SYMBOL_OFFSET_RE.search(location):
        return location
    depth = 0
    for idx in range(len(location) - 1, -1, -1):
        if location[idx] == ")":
            depth += 1
        elif location[idx] == "(":
            depth -= 1
            if depth == 0:
                prefix = location[:idx].rstrip()
                return prefix if prefix else location
    return location


def normalize_stack_frame(frame: str) -> str:
    s = frame.strip()
    cm = _CAUSED_BY_RE.match(s)
    if cm:
        return f"Caused by: {cm.group(1)}"
    nm = _NATIVE_FRAME_RE.match(s)
    if nm:
        pc_off, location = nm.group(1), _strip_symbol_offset(nm.group(2).strip())
        canonical_pc = pc_off.lstrip("0").lower() or "0"
        return f"#pc {canonical_pc} {location}"
    jm = _NUMBERED_ARKTS_FRAME_RE.match(s)
    if jm:
        s = "#" + jm.group(1).strip()
    s = _HEX_ADDR_RE.sub("0xADDR", s)
    s = _PID_TID_RE.sub(r"\1=N", s)
    return s


def is_actual_frame(line: str) -> bool:
    s = line.strip()
    if _COMPLETE_ARKTS_FRAME_RE.match(s):
        return True
    jm = _NUMBERED_ARKTS_FRAME_RE.match(s)
    if jm and _COMPLETE_ARKTS_FRAME_RE.match(jm.group(1).strip()):
        return True
    if _NATIVE_FRAME_RE.match(s):
        return s.count("(") == s.count(")")
    return False


def _is_truncated_frame(line: str) -> bool:
    s = line.strip()
    return bool(_FRAME_PREFIX_RE.match(s)) and not is_actual_frame(s)


@dataclass
class CrashInfo:
    bundle: str
    error_name: str
    error_message: str
    stacktrace: str
    raw: str
    faultlog: str = ""
    fault_type: str = "jscrash"
    pid: str = ""
    timestamp: str = ""
    stack_confirmed: bool = True

    @property
    def has_stack(self) -> bool:
        lines = self.stacktrace.splitlines()
        return any(is_actual_frame(ln) for ln in lines) and not any(_is_truncated_frame(ln) for ln in lines)

    def normalized_frames(self) -> list[str]:
        return [normalize_stack_frame(ln) for ln in self.stacktrace.splitlines() if ln.strip()]

    def signature(self) -> str:
        err = normalize_error_name(self.error_name)
        if not self.has_stack or not self.stack_confirmed or not err:
            return ""
        return f"{self.fault_type}:{err}\n" + "\n".join(self.normalized_frames())

    def to_dict(self) -> dict:
        return {
            "bundle": self.bundle,
            "fault_type": self.fault_type,
            "pid": self.pid,
            "timestamp": self.timestamp,
            "error_name": self.error_name,
            "error_message": self.error_message,
            "stacktrace": self.stacktrace,
            "has_stack": self.has_stack,
            "stack_confirmed": self.stack_confirmed,
            "signature": self.signature(),
            "faultlog": self.faultlog,
            "raw": self.raw,
        }


def parse_faultlog(text: str, filename: str = "") -> dict:
    explicit_type = (
        "cppcrash"
        if filename.startswith("cppcrash")
        else (
            "appfreeze"
            if filename.startswith("appfreeze")
            else ("jscrash" if filename.startswith(("jscrash", "hilog-jscrash")) else None)
        )
    )
    out = {
        "fault_type": explicit_type or "jscrash",
        "module": "",
        "pid": "",
        "timestamp": "",
        "error_name": "",
        "error_message": "",
        "stacktrace": "",
    }
    lines = text.splitlines()
    _TERMINAL_SECTIONS = (
        "========SubmitterStacktrace========",
        "SubmitterStacktrace:",
        "Other thread info:",
        "Registers:",
        "Memory near registers:",
        "Maps:",
        "OpenFiles:",
        "HiLog:",
        "EventLog:",
    )
    has_stacktrace_ahead = [False] * len(lines)
    seen_stack_below = False
    for idx in range(len(lines) - 1, -1, -1):
        raw_ln = lines[idx]
        col0 = bool(raw_ln) and not raw_ln[0].isspace()
        st = raw_ln.strip()
        if col0 and st.startswith(("Caused by:", "Error name:", "Error message:") + _TERMINAL_SECTIONS):
            seen_stack_below = False
        has_stacktrace_ahead[idx] = seen_stack_below
        if col0 and st.startswith("Stacktrace:"):
            seen_stack_below = True

    in_stack = False
    in_native_frames = False
    in_error_message = False
    in_caused_by = False
    seen_error_section = False
    seen_error_message = False
    frames: list[str] = []
    block_stack_start = 0
    block_has_stack = False
    for idx, line in enumerate(lines):
        is_col0 = bool(line) and not line[0].isspace()
        s = line.strip()
        if s.startswith("Module name:"):
            if not out["module"] and not seen_error_section:
                out["module"] = s.split(":", 1)[1].strip()
        elif s.startswith("Pid:"):
            if not out["pid"] and not seen_error_section:
                out["pid"] = s.split(":", 1)[1].strip()
        elif s.startswith("Timestamp:"):
            if not out["timestamp"] and not seen_error_section:
                out["timestamp"] = s.split(":", 1)[1].strip()
        elif s.startswith("Reason:"):
            if not in_error_message and not in_stack and not in_caused_by and not frames and not seen_error_message:
                reason_val = s.split(":", 1)[1].strip()
                if explicit_type is None and reason_val.startswith("Signal:"):
                    out["fault_type"] = "cppcrash"
                if not out["error_name"]:
                    out["error_name"] = normalize_error_name(reason_val)
        elif s.startswith("Caused by:") and is_col0:
            seen_error_section = True
            in_caused_by = True
            in_error_message = False
            frames.append(s)
            block_stack_start = len(frames)
            block_has_stack = False
        elif s.startswith("Error name:"):
            if not is_col0:
                continue
            seen_error_section = True
            if not out["error_name"] and not frames and not in_caused_by and not in_error_message and not seen_error_message:
                out["error_name"] = s.split(":", 1)[1].strip()
                in_stack = False
            elif (in_stack or in_caused_by) and not in_error_message:
                err_cls = s.split(":", 1)[1].strip()
                if err_cls:
                    frames.append(f"Caused by: {err_cls}")
                    block_stack_start = len(frames)
                    block_has_stack = False
        elif s.startswith("Error message:"):
            seen_error_section = True
            seen_error_message = True
            if not out["error_message"] and not frames and not in_caused_by:
                out["error_message"] = s.split(":", 1)[1].strip()
            in_stack = False
            in_native_frames = False
            in_error_message = True
        elif s.startswith("Stacktrace:") and is_col0:
            if block_has_stack:
                frames = frames[:block_stack_start]
            seen_error_section = True
            in_stack = True
            in_native_frames = False
            in_error_message = False
            block_has_stack = True
            suffix = s.split(":", 1)[1].strip()
            if suffix:
                frames.append(suffix)
        elif s.startswith("Fault thread info:") and is_col0:
            if in_stack:
                in_stack = False
            if explicit_type != "jscrash":
                seen_error_section = True
                in_native_frames = True
                in_error_message = False
        elif in_error_message and in_caused_by:
            if not has_stacktrace_ahead[idx] and is_col0 and s.startswith(_TERMINAL_SECTIONS):
                break
            if _NATIVE_FRAME_RE.match(s) or (not has_stacktrace_ahead[idx] and re.match(r"^#\d+\s+pc\b", s)):
                in_error_message = False
                in_stack = True
                block_has_stack = True
                frames.append(s)
            elif not is_col0 and _COMPLETE_ARKTS_FRAME_RE.match(s):
                in_error_message = False
                in_stack = True
                block_has_stack = True
                frames.append(s)
            elif not has_stacktrace_ahead[idx] and not is_col0 and (
                _UNCLOSED_ARKTS_FRAME_RE.match(s) or re.match(r"^#\d*\s*$", s)
            ):
                in_error_message = False
                in_stack = True
                block_has_stack = True
                frames.append(s)
        elif in_stack:
            if not s:
                continue
            if is_col0 and s.startswith(_TERMINAL_SECTIONS):
                break
            if ":" in s and not re.match(r"^at\s+", s) and not s.startswith("Caused by:") and s.split(":", 1)[0] in (
                "Device info", "Build info", "Fingerprint", "Timestamp", "Module name", "Version", "Pid", "Uid",
                "Process name", "Thread name", "Foreground", "Lifetime", "EventLog", "HybridStack",
                "NativeStack", "SubmitterStacktrace",
            ):
                in_stack = False
                continue
            frames.append(s)
        elif in_native_frames:
            if is_col0 and s.startswith(_TERMINAL_SECTIONS):
                break
            if not s:
                continue
            if _NATIVE_FRAME_RE.match(s) or s.startswith("#"):
                frames.append(s)
            elif is_col0 and s.startswith(("Memory near", "ELF")):
                in_native_frames = False
            elif frames and (s.startswith("Tid:") or s.startswith("Thread ")):
                in_native_frames = False

    if explicit_type is None and any(_NATIVE_FRAME_RE.match(f) for f in frames):
        out["fault_type"] = "cppcrash"
    out["stacktrace"] = "\n".join(frames)
    return out


def is_hilog_block_closed(raw: str) -> bool:
    in_stack = False
    for raw_ln in raw.splitlines():
        ln = raw_ln.rstrip("\r")
        is_col0 = bool(ln) and not ln[0].isspace()
        s = ln.strip()
        if not is_col0:
            continue
        if s.startswith("Error message:"):
            in_stack = False
        elif s.startswith("Stacktrace:"):
            in_stack = True
        elif in_stack and s.startswith(("HybridStack:", "SubmitterStacktrace:", "NativeStack:")):
            return True
    return False


def parse_appkit_hilog_crashes(
    raw_hilog: str,
    bundle: str,
    *,
    include_pending_headers: bool = False,
) -> dict[str, str]:
    active: dict[tuple[str, str, str], dict] = {}
    finished: list[dict] = []

    def _flush(key: tuple[str, str, str]) -> None:
        blk = active.pop(key, None)
        if blk:
            finished.append(blk)

    for raw_ln in raw_hilog.splitlines():
        ln = raw_ln.rstrip("\r")
        m = _HILOG_APPKIT_RE.match(ln)
        if not m:
            continue
        ts, pid, tid, proc_module, body = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)
        if not bundle_matches_module(proc_module, bundle):
            continue
        key = (proc_module, pid, tid)
        is_col0 = bool(body) and not body[0].isspace()
        is_exit_marker = is_col0 and bool(
            re.fullmatch(rf"{re.escape(proc_module)} is about to exit due to [A-Za-z_][A-Za-z0-9_]*", body)
        )
        blk = active.get(key)
        if is_exit_marker:
            if blk is not None:
                _flush(key)
            blk = {
                "module": proc_module,
                "pid": pid,
                "tid": tid,
                "ts": ts,
                "lines": [body],
                "has_error_name": False,
                "has_stack": False,
                "in_stack": False,
            }
            active[key] = blk
            continue
        if blk is None:
            continue
        if is_col0 and body.startswith("Error name:"):
            blk["has_error_name"] = True
        elif is_col0 and body.startswith("Error message:"):
            blk["in_stack"] = False
        elif is_col0 and body.startswith("Stacktrace:"):
            blk["has_stack"] = True
            blk["in_stack"] = True
        elif is_col0 and blk["in_stack"] and body.startswith(("HybridStack:", "SubmitterStacktrace:", "NativeStack:")):
            blk["lines"].append(body)
            _flush(key)
            continue
        blk["lines"].append(body)

    for key in list(active.keys()):
        _flush(key)

    out: dict[str, str] = {}
    counts: dict[str, int] = {}
    for blk in finished:
        ts_slug = re.sub(r"[^0-9]+", "_", blk["ts"]).strip("_")
        base_name = f"hilog-jscrash-{blk['module']}-{blk['pid']}-{blk['tid']}-{ts_slug}"
        idx = counts.get(base_name, 0) + 1
        counts[base_name] = idx
        if not (include_pending_headers or blk["has_error_name"] or blk["has_stack"]):
            continue
        name = base_name if idx == 1 else f"{base_name}_{idx}"
        header = [
            f"Module name:{blk['module']}",
            f"Pid:{blk['pid']}",
            f"Timestamp:{blk['ts']}",
        ]
        out[name] = "\n".join(header + blk["lines"]) + "\n"
    return out


@dataclass(frozen=True)
class FaultEvidenceResult:
    valid: bool
    reason: str
    fault_name: str
    parsed: dict
    closed: bool


def verify_fault_evidence(name: str, raw: str, bundle: str) -> FaultEvidenceResult:
    if not name or not raw:
        return FaultEvidenceResult(False, "empty_evidence", name, {}, False)
    if name.startswith("hilog-jscrash-"):
        blocks = parse_appkit_hilog_crashes(raw, bundle, include_pending_headers=False)
        if not blocks:
            parsed = parse_faultlog(raw, filename=name)
            if not bundle_matches_module(parsed.get("module", ""), bundle):
                return FaultEvidenceResult(False, "foreign_module", name, parsed, False)
            closed = is_hilog_block_closed(raw)
            if not closed:
                return FaultEvidenceResult(False, "unclosed_hilog_block", name, parsed, False)
            return FaultEvidenceResult(bool(parsed.get("stacktrace")), "ok" if parsed.get("stacktrace") else "missing_stack", name, parsed, closed)
        if len(blocks) != 1:
            return FaultEvidenceResult(False, "multiple_exit_blocks", name, {}, False)
        _, block_text = next(iter(blocks.items()))
        parsed = parse_faultlog(block_text, filename=name)
        closed = is_hilog_block_closed(block_text)
        if not closed:
            return FaultEvidenceResult(False, "unclosed_hilog_block", name, parsed, False)
        return FaultEvidenceResult(bool(parsed.get("stacktrace")), "ok" if parsed.get("stacktrace") else "missing_stack", name, parsed, closed)

    if not matches_bundle_faultlog(name, bundle):
        parsed = parse_faultlog(raw, filename=name)
        if not bundle_matches_module(parsed.get("module", ""), bundle):
            return FaultEvidenceResult(False, "foreign_filename", name, parsed, False)
    parsed = parse_faultlog(raw, filename=name)
    if parsed.get("module") and not bundle_matches_module(parsed["module"], bundle):
        return FaultEvidenceResult(False, "foreign_module", name, parsed, False)
    closed = _POST_STACK_RE.search(raw) is not None
    if not parsed.get("stacktrace"):
        return FaultEvidenceResult(False, "missing_stack", name, parsed, closed)
    return FaultEvidenceResult(True, "ok", name, parsed, closed)
