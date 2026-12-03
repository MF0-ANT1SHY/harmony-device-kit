"""OHOS faultlogger reports and explicitly fatal hilog events (not ordinary errors)."""
import hashlib
import re
from dataclasses import dataclass
from datetime import datetime

from .models import CrashRecord


@dataclass
class Fault:
    kind: str
    record: CrashRecord
    pid: str
    stamp: float
    file: str
    source: str = "faultlog"

    @property
    def signature(self):
        record = self.record
        cause = record.error_name + "|" + "|".join(record.stack_frames[:3] or [record.error_message])
        if self.kind == "cppcrash" and record.stack_frames and record.error_message != record.error_name:
            cause += "|" + record.error_message
        cause = re.sub(r"0x[0-9a-f]+|\b(?:pid|tid|uid|timestamp)[=: ]+\d+(?:\.\d+)?",
                       "#", cause, flags=re.I)
        return hashlib.sha256(cause.encode()).hexdigest()[:20]


def owner(name):
    return name.partition(":")[0]


def field(raw, name):
    match = re.search(r"^" + re.escape(name) + r":[ \t]*([^\r\n]+)", raw, re.M | re.I)
    return match[1].strip() if match else ""


SIGNAL = re.compile(r"\bSIG(?:ABRT|SEGV|BUS|ILL|FPE|SYS|TRAP)\b")
FREEZE = re.compile(r"\b(?:\w*(?:FREEZE|BLOCK|TIMEOUT)\w*)\b")
FILE = re.compile(r"^(cppcrash|appfreeze|jscrash)-(.+?)-\d+-\d+\.log$")


def fault_event(raw, filename="", zone=None):
    header = re.split(r"^(?:HiLog|EventLog|Other thread info|Registers|Maps):", raw, maxsplit=1, flags=re.M)[0]
    match = FILE.fullmatch(filename)
    bundle = owner(field(header, "Module name") or field(header, "Process name") or (match[2] if match else ""))
    reason = field(header, "Reason")
    name, message = field(header, "Error name"), field(header, "Error message")
    signal = SIGNAL.search(reason)
    kind = filename.partition("-")[0]
    if kind not in ("cppcrash", "jscrash", "appfreeze"):
        if signal:
            kind = "cppcrash"
        elif name or message:
            kind = "jscrash"
        elif FREEZE.search(reason):
            kind = "appfreeze"
        else:
            return None
    if not (bundle and (reason or name or message)):
        return None
    frames = []
    for line in header.splitlines():
        pc = re.match(r"^\s*#\d+ pc ([0-9a-fA-F]+) (\S+)", line)
        if pc:
            # OHOS pc is module-relative: retain unsymbolized sites, ignore ASLR/build IDs.
            frames.append(f"{pc[2].split('(')[0]}+{int(pc[1], 16):x}")
        elif re.match(r"^\s*(?:#\d+ )?at ", line):
            frames.append(re.sub(r"^\s*(?:#\d+ )?", "", line))
        if len(frames) == 3:
            break
    name = signal[0] if signal and kind == "cppcrash" else name or reason or kind
    if kind == "cppcrash":
        message = field(header, "LastFatalMessage") or message
    if kind == "appfreeze":
        frames = []  # thread snapshots vary while the same watchdog event is blocked
    stamp = 0.0
    if zone:
        try:
            stamp = datetime.fromisoformat(field(header, "Timestamp")).replace(tzinfo=zone).timestamp()
        except ValueError:
            if match:
                try:
                    token = filename.rsplit("-", 1)[1].removesuffix(".log")
                    stamp = datetime.strptime(token, "%Y%m%d%H%M%S%f").replace(tzinfo=zone).timestamp()
                except ValueError:
                    pass
    rec = CrashRecord(bundle, name, message or name, frames, raw)
    return Fault(kind, rec, field(header, "Pid"), stamp, filename)


_LINE = re.compile(
    r"^(?P<ts>\d+\.\d+|\d\d-\d\d \d\d:\d\d:\d\d\.\d+)\s+(?P<pid>\d+)[- ]+"
    r"(?P<tid>\d+)\s+(?P<level>[DIWEF])\s+(?P<source>\S+?):(?:\s+|$)(?P<body>.*)$"
)
_EXIT = re.compile(r"([\w.]+(?::[\w.]+)?) is about to exit due to (\w+)")
_SAVED = re.compile(r"Start saving Faultlog of Process:(\d+), Name:([^,]+), Reason:(.+)")
_PROCESS_EXIT = re.compile(r"(?:^|\])([\w.]+(?::[\w.]+)?) with pid (\d+) exit with signal:(\d+)$")
_SIGNALS = {"4": "SIGILL", "5": "SIGTRAP", "6": "SIGABRT", "7": "SIGBUS", "8": "SIGFPE",
            "11": "SIGSEGV", "31": "SIGSYS"}
_FATAL = re.compile(r"Fatal signal|Signal:SIG|uncaught (?:exception|\w*Error)|Fatal (?:JS|ArkTS|exception)|assertion .+ failed", re.I)


def is_fault_line(line):
    """Retain event markers and stack continuations, not an hour of ordinary app errors."""
    m = _LINE.match(line)
    if not m:
        return False
    tag, body = m["source"].split("/")[-1], m["body"]
    if tag == "AppKit" and (body.startswith(("Error name:", "Error message:", "at "))
                            or _EXIT.fullmatch(body)):
        return True
    return bool((tag == "APPSPAWN" and _PROCESS_EXIT.search(body))
                or (tag == "Faultlogger_Base" and _SAVED.search(body))
                or (m["level"] in "EF" and _FATAL.search(body)))


def hilog_events(raw, since=0.0, pid_windows=()):
    """Associate continuations by PID, TID and tag; never attribute an arbitrary bundle mention."""
    events = []
    pending = {}
    for line in raw.splitlines():
        m = _LINE.match(line)
        if not m:
            continue
        stamp = float(m["ts"]) if "-" not in m["ts"] else 0.0
        if stamp < since:
            continue
        parts = m["source"].split("/")
        tag, body, pid = parts[-1], m["body"], m["pid"]
        stream = (pid, m["tid"], tag)
        died = _PROCESS_EXIT.search(body)
        app_exit, saved = _EXIT.fullmatch(body), _SAVED.search(body)
        source = tag
        if tag == "AppKit" and app_exit:
            bundle, kind, cause = owner(app_exit[1]), "jscrash", app_exit[2]
        elif tag == "Faultlogger_Base" and saved:
            pid, bundle, cause = saved[1], owner(saved[2]), saved[3].removesuffix(".")
            sig = SIGNAL.search(cause)
            if sig:
                kind = "cppcrash"
            elif re.search(r"\b(?:\w*BLOCK_3S|LIFECYCLE_HALF_TIMEOUT(?:_WARNING)?|SERVICE_WARNING)\b", cause):
                continue  # Hiview writes these warnings even if the app recovers.
            elif FREEZE.search(cause):
                kind = "appfreeze"
            elif re.search(r"\b(?:\w*Error|\w*Exception|jscrash)\b", cause, re.I):
                kind = "jscrash"
            else:
                continue  # This tag also publishes non-crash diagnostic records.
            cause = sig[0] if sig else cause
        elif tag == "APPSPAWN" and died and died[3] in _SIGNALS:
            bundle, pid, kind, cause = owner(died[1]), died[2], "cppcrash", _SIGNALS[died[3]]
        elif m["level"] in "EF" and _FATAL.search(body):
            if len(parts) >= 3:
                bundle = owner(parts[-2])
            else:
                bundle = next((b for p, start, end, b in pid_windows
                               if pid == p and start <= stamp <= end), "")
                if not bundle:
                    continue
            sig = SIGNAL.search(body)
            if sig:
                kind, cause = "cppcrash", sig[0]
            elif re.search("signal|assertion", body, re.I):
                kind, cause = "cppcrash", body
            else:
                kind, cause = "jscrash", body
        else:
            event = pending.get(stream)
            if event and stamp - event.stamp <= 2:
                if body.startswith("Error name:"):
                    event.record.error_name = body.partition(":")[2].strip()
                elif body.startswith("Error message:"):
                    event.record.error_message = body.partition(":")[2].strip()
                elif body.startswith("at "):
                    event.record.stack_frames.append(body.strip())
                else:
                    continue
                event.record.raw_log += "\n" + line
            continue
        rec = CrashRecord(bundle, cause, cause, raw_log=line)
        event = Fault(kind, rec, pid, stamp, "", source)
        events.append(event)
        pending[stream] = event
    return events


def crash_result(files, logs):
    # Multiple channels can describe the same death. Distinct files are always instances,
    # even if their normalized signatures match. Do not join repeated deaths by signature.
    instances = list(files)
    channels = [{e.source} for e in instances]
    for log in logs:
        candidates = [
            (abs(e.stamp - log.stamp), i) for i, e in enumerate(instances)
            if log.source not in channels[i] and e.kind == log.kind
            and e.record.bundle_name == log.record.bundle_name and e.pid and e.pid == log.pid
            and abs(e.stamp - log.stamp) <= 5
        ]
        if candidates:
            _, i = min(candidates)
            channels[i].add(log.source)
        else:
            instances.append(log)
            channels.append({log.source})
    unique = {}
    for e in instances:
        key = (e.record.bundle_name, e.kind, e.signature)
        detail = (e.record.error_message if e.record.error_message != e.record.error_name
                  else e.record.top_frame)
        summary = e.record.error_name
        if detail and detail != summary:
            summary += ": " + detail
        unique.setdefault(key, dict(type=e.kind, signature=e.signature, file=e.file, summary=summary[:240]))
    return dict(crash_count=len(instances), unique_crashes=len(unique), crashes=list(unique.values()))
