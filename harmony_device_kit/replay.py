"""High-level replay adapter for Sapienz-style directed GUI testing.

`HarmonyDevice` is the transport/capability layer.  `ReplayDevice` adds the
operation-level contract a test replayer needs: boolean action status, one-round-trip
observation with transport separation, run-scoped crash collection, exact-text entry,
installation checks and screenshot witnesses.
"""

from __future__ import annotations

import base64
import json
import re
import shlex
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .crash import ParsedCrash, parse_crash_detail
from .device import HarmonyDevice
from .ui_model import Screen, parse_layout

_LAYOUT_PATH = "/data/local/tmp/hdk_replay_layout.json"


@dataclass
class ReplayCrash:
    """A crash observed by the replay adapter."""

    app_dead: bool
    trace: str = ""
    faultlog_name: str = ""
    confirmed: bool = True
    parsed: Optional[ParsedCrash] = None
    observed_at: float = 0.0


class ReplayDevice(HarmonyDevice):
    """Transport + replay-level operations used by a MotifCore-style replayer."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.ime_ready = False
        self.log_clean_ok = False

    # --------------------------------------------------------------- packaging
    def install_hap(  # type: ignore[override]
        self, local_hap: Path, timeout_s: float = 300.0, remote_name: str | None = None
    ) -> tuple[bool, str]:
        """Install a HAP; the transport layer owns its internal retry/timeout policy."""
        return super().install_hap(local_hap, remote_name)

    # ------------------------------------------------------------------ state
    def pidof_ex(self, bundle_name: str) -> tuple[str, bool]:
        rc, out = self.shell(
            f"pidof {shlex.quote(bundle_name)}; echo __HDK_PID_DONE__", timeout=10
        )
        if rc != 0 or "__HDK_PID_DONE__" not in out:
            return "", False
        body = out.split("__HDK_PID_DONE__", 1)[0]
        first = body.splitlines()[0].strip() if body.splitlines() else ""
        return (first if first.isdigit() else ""), True

    def clean_faultlogs(self, bundle_name: str) -> None:
        self.clean_app_and_faultlogs(bundle_name, clear_hilog=True, mark_start=True)
        self.log_clean_ok = not self.list_faultlogs(
            bundle_name, only_since_run_start=True
        )

    def is_installed(self, bundle_name: str) -> bool:
        rc, out = self.shell(f"bm dump -n {shlex.quote(bundle_name)} 2>&1", timeout=15)
        return rc == 0 and "error:" not in out.lower() and bundle_name in out

    def reset_target_connection(self) -> None:
        self._run_host(
            f"pkill -f '[h]dc -t {self.target} shell' 2>/dev/null || true", timeout=10
        )
        self._run_host(
            f"{shlex.quote(self.hdc_bin)} tconn {shlex.quote(self.target)} -remove "
            f"2>/dev/null || true; "
            f"{shlex.quote(self.hdc_bin)} tconn {shlex.quote(self.target)}",
            timeout=15,
        )

    # ------------------------------------------------------------------- view
    def dump_screen(self, bundle_name: str = "") -> Optional[Screen]:
        rc, out = self.shell(
            f"rm -f {_LAYOUT_PATH}; "
            f"if uitest dumpLayout -p {_LAYOUT_PATH} >/dev/null 2>&1 && "
            f"[ -s {_LAYOUT_PATH} ]; then "
            f"echo __HDK_LAYOUT_B64__; base64 {_LAYOUT_PATH}; "
            f"else echo __HDK_DUMP_FAILED__; fi",
            timeout=20,
        )
        if rc != 0 or "__HDK_LAYOUT_B64__" not in out:
            return None
        blob = "".join(
            line.strip()
            for line in out.split("__HDK_LAYOUT_B64__", 1)[1].splitlines()
            if line.strip() and not line.strip().startswith("#")
        )
        try:
            layout = json.loads(base64.b64decode(blob, validate=False).decode("utf-8"))
        except (ValueError, json.JSONDecodeError):
            return None
        return parse_layout(layout, bundle_name=bundle_name)

    def observe_ex(self, bundle_name: str) -> tuple[Optional[Screen], bool, bool]:
        """One round trip: ``(screen, alive, transport_ok)``."""
        b = shlex.quote(bundle_name)
        cmd = (
            f"rm -f {_LAYOUT_PATH}; PID=$(pidof {b}); echo \"__HDK_PID__=$PID\"; "
            f'if [ -n "$PID" ]; then '
            f"if uitest dumpLayout -p {_LAYOUT_PATH} >/dev/null 2>&1 && [ -s {_LAYOUT_PATH} ]; then "
            f"echo __HDK_LAYOUT_B64__; base64 {_LAYOUT_PATH}; "
            f"else echo __HDK_DUMP_FAILED__; fi; "
            f"else echo __HDK_DEAD__; fi"
        )
        rc, out = self.shell(cmd, timeout=25)
        if rc != 0 or "__HDK_PID__" not in out:
            return None, False, False
        if "__HDK_DEAD__" in out:
            return None, False, True
        if "__HDK_LAYOUT_B64__" not in out:
            return None, True, True
        blob = "".join(
            line.strip()
            for line in out.split("__HDK_LAYOUT_B64__", 1)[1].splitlines()
            if line.strip() and not line.strip().startswith("#")
        )
        try:
            layout = json.loads(base64.b64decode(blob, validate=False).decode("utf-8"))
        except (ValueError, json.JSONDecodeError):
            return None, True, True
        return parse_layout(layout, bundle_name=bundle_name), True, True

    # --------------------------------------------------------------- actions
    def click(self, x: int, y: int) -> bool:  # type: ignore[override]
        rc, out = self.shell(f"uitest uiInput click {int(x)} {int(y)}", timeout=10)
        return rc == 0 and "[Fail]" not in out

    def long_click(self, x: int, y: int) -> bool:  # type: ignore[override]
        rc, out = self.shell(f"uitest uiInput longClick {int(x)} {int(y)}", timeout=10)
        return rc == 0 and "[Fail]" not in out

    def swipe(self, x1: int, y1: int, x2: int, y2: int, velocity: int = 800) -> bool:  # type: ignore[override]
        rc, out = self.shell(
            f"uitest uiInput swipe {int(x1)} {int(y1)} {int(x2)} {int(y2)} {velocity}",
            timeout=12,
        )
        return rc == 0 and "[Fail]" not in out

    def key_back(self) -> bool:  # type: ignore[override]
        rc, out = self.shell("uitest uiInput keyEvent Back", timeout=10)
        return rc == 0 and "[Fail]" not in out

    def type_text(self, text: str) -> bool:
        safe = text.replace("\n", " ").replace("\r", " ")[:64]
        ok = True
        parts = [
            "uitest uiInput keyEvent 2072 2017",
            "uitest uiInput keyEvent 2055",
        ]
        rc, out = self.shell("; ".join(parts), timeout=10)
        ok = ok and rc == 0 and "[Fail]" not in out
        for chunk in re.findall(r"[0-9]+|[^0-9]+", safe) or [safe]:
            rc, out = self.shell(f"uitest uiInput text {shlex.quote(chunk)}", timeout=10)
            ok = ok and rc == 0 and "[Fail]" not in out
            time.sleep(0.2)
            rc, out = self.shell("uitest uiInput keyEvent 2054", timeout=8)
            ok = ok and rc == 0 and "[Fail]" not in out
            time.sleep(0.2)
        self.shell("aa force-stop com.huawei.hmos.inputmethod 2>/dev/null || true", timeout=10)
        if ok:
            self.ime_ready = True
        return ok

    # -------------------------------------------------------------- lifecycle
    def restart_app_ex(
        self,
        bundle_name: str,
        ability_name: str = "EntryAbility",
        timeout_s: float = 25.0,
    ) -> tuple[bool, Optional[ReplayCrash]]:
        if timeout_s <= 0.5:
            return False, None
        deadline = time.monotonic() + timeout_s
        pid, transport = self.pidof_ex(bundle_name)
        if transport and pid:
            self.force_stop(bundle_name)
        if time.monotonic() >= deadline:
            return False, None
        started = time.time()
        ok, _ = self.start_ability(bundle_name, ability_name)
        if not ok:
            return False, None
        remaining = max(0.5, deadline - time.monotonic())
        if not self.wait_for_app_ready(bundle_name, timeout_s=remaining):
            crash = self.collect_crash(bundle_name, since=started)
            if crash is not None and crash.confirmed:
                return False, crash
            return False, None
        return True, None

    # ---------------------------------------------------------------- crashes
    def collect_crash(
        self, bundle_name: str, timeout_s: float = 15.0, since: Optional[float] = None
    ) -> Optional[ReplayCrash]:
        pid, transport = self.pidof_ex(bundle_name)
        if not transport:
            return None
        if pid:
            return None
        deadline = time.time() + timeout_s
        trace = ""
        fault_name = ""
        source = ""
        while True:
            trace = self.read_appkit_crash_hilog(bundle_name)
            if trace:
                source = "hilog"
                break
            files = self.list_faultlogs(bundle_name, only_since_run_start=True)
            if files:
                fault_name = files[-1]
                trace = self.read_faultlog(fault_name)
                if trace:
                    source = "faultlog"
                    break
            if time.time() >= deadline:
                break
            time.sleep(0.5)
        if not trace:
            return ReplayCrash(
                app_dead=True,
                trace=(
                    f"Error name: ProcessKilled\n"
                    f"Error message: {bundle_name} process exited without an app fault diagnostic"
                ),
                faultlog_name=fault_name,
                confirmed=False,
                observed_at=time.time(),
            )
        parsed = parse_crash_detail(trace)
        confirmed = bool(
            parsed.error_name
            and parsed.error_name != "ProcessKilled"
            and source in ("hilog", "faultlog")
        )
        if parsed.module and parsed.module != bundle_name:
            confirmed = False
        if source == "hilog" and not self.log_clean_ok:
            confirmed = False
        return ReplayCrash(
            app_dead=True,
            trace=trace,
            faultlog_name=fault_name,
            confirmed=confirmed,
            parsed=parsed,
            observed_at=time.time(),
        )

    def capture_screenshot(self, local_path: Path) -> str:
        remote = f"/data/local/tmp/hdk_shot_{uuid.uuid4().hex[:10]}.png"
        inner = (
            f"rm -f {remote}; "
            f"if uitest screenCap -p {remote} >/dev/null 2>&1 && [ -s {remote} ]; "
            f"then base64 {remote}; fi"
        )
        rc, out = self.shell(inner, timeout=30)
        if rc != 0 or not out:
            return ""
        try:
            raw = base64.b64decode("".join(out.split()), validate=False)
        except ValueError:
            return ""
        if not raw.startswith(b"\x89PNG"):
            return ""
        local_path = Path(local_path)
        local_path.parent.mkdir(parents=True, exist_ok=True)
        local_path.write_bytes(raw)
        return str(local_path)
