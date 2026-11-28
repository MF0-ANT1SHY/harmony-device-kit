"""HarmonyOS crash log parser and crash-trace matcher (AppKit / ArkCompiler / faultlogger)."""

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


def _parse_frame_identity(frame: str) -> tuple[str, str]:
    """Extract `(exact_function_name, file_basename)` from a stack frame line."""
    tokens = frame.strip().split()
    func = tokens[0] if tokens else ""
    file_base = ""
    lpar = frame.find("(")
    rpar = frame.rfind(")")
    if lpar != -1 and rpar > lpar:
        inner = frame[lpar + 1 : rpar].strip()
        path_only = re.sub(r":\d+(?::\d+)?$", "", inner).strip()
        if re.search(r"\.(?:ets|tsx|ts|jsx|js)$", path_only, re.IGNORECASE):
            file_base = path_only.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if not file_base:
        m = re.search(
            r"([A-Za-z0-9_.-]+\.(?:ets|tsx|ts|jsx|js))(?::\d+|\)|$|\s)",
            frame,
            re.IGNORECASE,
        )
        if m:
            file_base = m.group(1).lower()
    return func, file_base


def match_expected_crash(observed: CrashRecord, expected_trace: str) -> str:
    """Compare an observed crash against an expected `crash_trace.log`.

    Returns one of:
    - `exact_frame_and_error`
    - `error_and_message`
    - `error_name_only`
    - `unparseable_expected_trace`
    - `mismatch`
    """
    exp = parse_harmony_crash(expected_trace, bundle_name=observed.bundle_name)
    if exp is None:
        return "unparseable_expected_trace"

    name_ok = observed.error_name.lower() == exp.error_name.lower()
    if not name_ok:
        return "mismatch"

    # Strict top-frame comparison: match the observed TOP frame (index 0), not an arbitrary lower frame
    frame_ok = False
    if exp.top_frame and observed.stack_frames:
        exp_func, exp_file = _parse_frame_identity(exp.top_frame)
        obs_func, obs_file = _parse_frame_identity(observed.stack_frames[0])
        if exp_func and obs_func == exp_func:
            if not exp_file or obs_file == exp_file:
                frame_ok = True

    # Strict error message match: require exact equality or substantial overlap (>= 16 chars)
    obs_msg = observed.error_message.strip().lower()
    exp_msg = exp.error_message.strip().lower()
    msg_ok = bool(exp_msg) and bool(obs_msg) and (
        obs_msg == exp_msg
        or (len(exp_msg) >= 16 and len(obs_msg) >= 16 and (exp_msg[:32] in obs_msg or obs_msg[:32] in exp_msg))
    )

    if frame_ok and name_ok:
        return "exact_frame_and_error"
    if msg_ok and name_ok:
        return "error_and_message"
    return "error_name_only"


MATCH_QUALITY_RANK: dict[str, int] = {
    "none": 0,
    "unparseable_expected_trace": 1,
    "mismatch": 2,
    "crash_observed_different_signature": 2,
    "error_name_only": 3,
    "error_and_message": 4,
    "exact_frame_and_error": 5,
    "any_crash": 5,
}


def is_target_crash_reproduced(match_quality: str) -> bool:
    """Only strong signature matches count as reproducing a specified target crash."""
    return match_quality in ("exact_frame_and_error", "error_and_message")
