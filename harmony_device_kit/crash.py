"""HarmonyOS crash log parsers (AppKit / ArkCompiler / faultlogger).

Format facts only: whether an observed crash *reproduces* an expected one, and how match
qualities are ranked, is the fuzzing tool's oracle policy and lives in the tool, not here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

_MODULE_RE = re.compile(r"Module name:[ \t]*(\S+)")
_ERROR_NAME_RE = re.compile(r"Error name:[ \t]*(\S+)")
_ERROR_MSG_RE = re.compile(r"Error message:[ \t]*([^\r\n]*)")
_STACK_FRAME_RE = re.compile(r"^\s*at\s+(.+)$", re.MULTILINE)
_GENERIC_ERR_RE = re.compile(
    r"\b(TypeError|RangeError|ReferenceError|SyntaxError|Error|SIGSEGV|SIGABRT)\b[:\s]*(.*)"
)


@dataclass(frozen=True)
class StackFrame:
    """Single parsed stack frame from a HarmonyOS JsError / AppKit / CppCrash log."""

    function: str
    file_path: str
    line: int = 0
    column: int = 0
    raw: str = ""

    @property
    def normalized_file(self) -> str:
        return normalize_frame_path(self.file_path)


@dataclass
class CrashRecord:
    """Structured representation of an observed HarmonyOS crash."""

    bundle_name: str
    error_name: str
    error_message: str
    stack_frames: list[str] = field(default_factory=list)
    raw_log: str = ""
    step: int = 0
    elapsed_s: float = 0.0

    @property
    def top_frame(self) -> str:
        return self.stack_frames[0] if self.stack_frames else ""

    @property
    def signature(self) -> str:
        return f"{self.error_name}|{self.top_frame or self.error_message[:80]}"


def parse_harmony_crash(raw_log: str, bundle_name: str = "") -> Optional[CrashRecord]:
    """Parse an ArkTS JsError or native faultlogger dump into a structured `CrashRecord`."""
    if not raw_log or not raw_log.strip():
        return None

    m_mod = _MODULE_RE.search(raw_log)
    m_name = _ERROR_NAME_RE.search(raw_log)
    m_msg = _ERROR_MSG_RE.search(raw_log)
    frames = [f.strip() for f in _STACK_FRAME_RE.findall(raw_log)]

    mod = m_mod.group(1).strip() if m_mod else bundle_name
    err_name = m_name.group(1).strip() if m_name else ""
    err_msg = m_msg.group(1).strip() if m_msg else ""

    if not err_name:
        mg = _GENERIC_ERR_RE.search(raw_log)
        if mg:
            err_name = mg.group(1).strip()
            err_msg = err_msg or mg.group(2).strip()
        elif "FATAL" in raw_log or "SIGSEGV" in raw_log or "SIGABRT" in raw_log:
            err_name = "NativeCrash"
        else:
            return None

    return CrashRecord(
        bundle_name=mod,
        error_name=err_name,
        error_message=err_msg,
        stack_frames=frames,
        raw_log=raw_log,
    )


# --------------------------------------------------------------------------- #
# Detailed trace model used by Sapienz-style replay oracles.
# --------------------------------------------------------------------------- #

_NATIVE_AT = re.compile(
    r"^\s*#\d+\s+at\s+(?P<fn>[^\s(]+)(?:\s+\S+)?\s+\((?P<file>[^):]+):(?P<line>\d+)(?::(?P<col>\d+))?\)"
)
_NATIVE_PC = re.compile(r"^\s*#\d+\s+pc\s+(?P<pc>[0-9a-fA-Fx]+)\s+(?P<lib>\S+)")
_FRAME_WITH_FN = re.compile(
    r"^\s*at\s+(?P<fn>[^\s(]+(?:\s+[^\s(]+)?)\s+\((?P<file>[^):]+):(?P<line>\d+)(?::(?P<col>\d+))?\)\s*$"
)
_FRAME_NO_FN = re.compile(r"^\s*at\s+(?P<file>[^):]+):(?P<line>\d+)(?::(?P<col>\d+))?\s*$")
_SIGNAL_RE = re.compile(r"(?:Reason:\s*)?Signal\s*[:=]\s*(?P<sig>SIG[A-Z0-9]+)")


def normalize_frame_path(file_path: str) -> str:
    p = (file_path or "").replace("\\", "/")
    for marker in ("src/main/ets/", "ets/", "src/"):
        idx = p.find(marker)
        if idx != -1:
            prefix = p[:idx].rstrip("/")
            mod = prefix.rsplit("/", 1)[-1] if prefix else ""
            rel = p[idx:]
            return f"{mod}/{rel}" if mod else rel
    return p.lstrip("./")


@dataclass
class ParsedCrash:
    """Detailed ordered JS/native trace (error, module, frames, identity)."""

    error_name: str = ""
    error_message: str = ""
    module: str = ""
    frames: list[StackFrame] = field(default_factory=list)
    native_frames: list[str] = field(default_factory=list)
    frame_stream: list[str] = field(default_factory=list)
    raw: str = ""
    is_native: bool = False

    @property
    def app_frames(self) -> list[StackFrame]:
        return [
            f
            for f in self.frames
            if f.file_path
            and not f.file_path.lower().startswith(("@ohos.", "@system.", "@kit."))
            and not f.file_path.lower().endswith(".so")
        ]

    @property
    def top_app_frame(self) -> Optional[StackFrame]:
        frames = self.app_frames
        return frames[0] if frames else None

    def signature(self) -> str:
        parts = [self.error_name]
        if self.frame_stream:
            parts.append(";".join(self.frame_stream))
        else:
            parts.append(self.error_message)
        import hashlib

        return hashlib.sha1("|".join(parts).encode("utf-8")).hexdigest()[:16]

    def describe(self) -> dict:
        top = self.top_app_frame
        return {
            "error_name": self.error_name,
            "error_message": self.error_message,
            "module": self.module,
            "signature": self.signature(),
            "top_app_frame": (
                {
                    "function": top.function,
                    "file": normalize_frame_path(top.file_path),
                    "line": top.line,
                }
                if top
                else None
            ),
            "is_native": self.is_native,
        }


def parse_crash_detail(raw_log: str, module_hint: str = "") -> ParsedCrash:
    """Parse a HarmonyOS JS/native diagnostic into an ordered detailed trace."""
    if not raw_log:
        return ParsedCrash(module=module_hint)
    m = _MODULE_RE.search(raw_log)
    module = m.group(1).strip() if m else module_hint
    m = _ERROR_NAME_RE.search(raw_log)
    error_name = m.group(1).strip() if m else ""
    m = _ERROR_MSG_RE.search(raw_log)
    error_message = m.group(1).strip() if m else ""
    if not error_name:
        mg = _GENERIC_ERR_RE.search(raw_log)
        if mg and mg.group(1).strip() not in ("SIGSEGV", "SIGABRT"):
            error_name = mg.group(1).strip()
            error_message = error_message or mg.group(2).strip()

    signal_token = ""
    if not error_name:
        ms = _SIGNAL_RE.search(raw_log)
        if ms:
            sig = ms.group("sig").strip()
            if sig in ("SIGSEGV", "SIGABRT", "SIGBUS", "SIGILL", "SIGFPE", "SIGSYS", "SIGTRAP"):
                error_name = "NativeCrash"
                error_message = sig
                signal_token = f"signal:{sig}"

    frames: list[StackFrame] = []
    native_lines: list[str] = []
    stream: list[str] = []
    if signal_token:
        stream.append(signal_token)
    for line in raw_log.splitlines():
        nat = _NATIVE_AT.match(line)
        if nat:
            file_s = nat.group("file").strip()
            fn = nat.group("fn")
            line_no = int(nat.group("line"))
            col = int(nat.group("col") or 0)
            frames.append(StackFrame(fn, file_s, line_no, col, line.strip()))
            stream.append(f"js:{fn}@{normalize_frame_path(file_s)}:{line_no}:{col}")
            continue
        nat = _NATIVE_PC.match(line)
        if nat:
            token = f"{normalize_frame_path(nat.group('lib'))}+{nat.group('pc')}"
            native_lines.append(token)
            stream.append(f"native:{token}")
            continue
        fm = _FRAME_WITH_FN.match(line)
        if fm:
            parts = fm.group("fn").strip().split()
            fn = parts[0] if parts else "anonymous"
            file_s = fm.group("file").strip()
            line_no = int(fm.group("line"))
            col = int(fm.group("col") or 0)
            frames.append(StackFrame(fn, file_s, line_no, col, line.strip()))
            stream.append(f"js:{fn}@{normalize_frame_path(file_s)}:{line_no}:{col}")
            continue
        fm = _FRAME_NO_FN.match(line)
        if fm:
            file_s = fm.group("file").strip()
            line_no = int(fm.group("line"))
            col = int(fm.group("col") or 0)
            frames.append(StackFrame("anonymous", file_s, line_no, col, line.strip()))
            stream.append(f"js:anonymous@{normalize_frame_path(file_s)}:{line_no}:{col}")

    return ParsedCrash(
        error_name=error_name,
        error_message=error_message,
        module=module,
        frames=frames,
        native_frames=native_lines,
        frame_stream=stream,
        raw=raw_log,
        is_native=bool(native_lines) or error_name == "NativeCrash",
    )
