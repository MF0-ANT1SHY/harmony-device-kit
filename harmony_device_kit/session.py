"""Cursor-based HarmonyOS test session driver built on ``harmony_device_kit.device.HarmonyDevice``.

Provides:
* Auto-discovery of local or remote ``hdc`` binaries (``discover_hdc_bin``).
* Neutral screen wake/unlock with opt-in emulator services (``emulator_wake``).
* Strict app reset (``reset_app``) and non-invasive cursor-based crash collection
  (``list_fatal_faultlogs``, ``collect_new_crashes``, ``collect_crash``) with automatic
  non-overlapping fallback to OpenHarmony ``AppKit`` ``hilog`` when ``FAULTLOG_DIR`` is absent.
* Single-shell batched action injection + observation (``step_and_observe``, ``observe_state``)
  with confirmed action return codes (``__HDK_ACT_RC__:0``) and quote-aware command splitting.
* Neutral ``uitest uiInput`` shell command builders (click, longClick, keyEvent, swipe, text).
"""

from __future__ import annotations

import json
import os
import pty
import re
import select
import shlex
import shutil
import subprocess
import sys
import time
import uuid

from harmony_device_kit.device import DEFAULT_REMOTE_HDC, HarmonyDevice as _BaseHarmonyDevice
from harmony_device_kit.faultlog import (
    FAULTLOG_DIR,
    CrashInfo,
    bundle_matches_module,
    is_hilog_block_closed,
    normalize_error_name,
    parse_appkit_hilog_crashes,
    parse_faultlog,
)


class DeviceError(RuntimeError):
    """Raised when a HarmonyOS device control, reset, or observation command fails."""


def discover_hdc_bin(explicit: str | None = None, env_var: str = "HDK_HDC_BIN") -> str:
    """Locate ``hdc`` from explicit path, environment variable, ``PATH``, or known SDK paths."""
    if explicit:
        return explicit
    for var in (env_var, "APE_HDC_BIN"):
        env_bin = os.environ.get(var)
        if env_bin:
            return env_bin
    found = shutil.which("hdc")
    if found:
        return found
    for cand in (
        DEFAULT_REMOTE_HDC,
        "/data3/syang75/odin/toolchain/command-line-tools/sdk/default/openharmony/toolchains/hdc",
    ):
        if os.path.exists(cand):
            return cand
    return "hdc"


class HarmonyTestDevice(_BaseHarmonyDevice):
    """Extended HarmonyOS device driver with cursor-based crash oracle and batched step/observe."""

    OBS_HELPER = "/data/local/tmp/hdk_obs.sh"
    OBS_HELPER_BODY = """#!/bin/sh
# Batched HarmonyOS action + observation step.
# Inputs: HDK_ACT = shell command, HDK_B = bundle, HDK_T = throttle (ms), HDK_L = layout path
eval "$HDK_ACT" >/dev/null 2>&1
ACT_RC=$?
echo __APE_ACT_RC__:$ACT_RC
sleep $(($HDK_T / 1000)).$(printf %03d $(($HDK_T % 1000)))
if [ -n "$(pidof com.huawei.hmos.inputmethod 2>/dev/null)" ]; then
aa force-stop com.huawei.hmos.inputmethod >/dev/null 2>&1 || true
fi
PID=$(pidof "$HDK_B")
if [ -z "$PID" ]; then
echo __APE_DEAD__
else
if uitest dumpLayout -p "$HDK_L" >/dev/null 2>&1; then
echo __APE_LAYOUT__
cat "$HDK_L"
else
sleep 0.35
if uitest dumpLayout -p "$HDK_L" >/dev/null 2>&1; then
echo __APE_LAYOUT__
cat "$HDK_L"
fi
fi
fi
true
"""

    def __init__(
        self,
        target: str,
        ssh_host: str | None = None,
        hdc_bin: str | None = None,
        layout_tmp: str | None = None,
        emulator_wake: bool = False,
        staging_dir: str = "/data3/syang75/hdk-haps",
        use_hvc: bool = False,
    ):
        resolved = hdc_bin if hdc_bin is not None else ("" if ssh_host else discover_hdc_bin())
        super().__init__(
            target=target,
            ssh_host=ssh_host,
            hdc_bin=resolved,
            staging_dir=staging_dir,
            use_hvc=use_hvc,
            is_emulator=True if emulator_wake else None,
        )
        self._explicit_hdc = hdc_bin
        self.emulator_wake = emulator_wake
        self.layout_tmp = layout_tmp or f"/data/local/tmp/hdk_layout_{os.getpid()}_{uuid.uuid4().hex[:6]}.json"
        self._pending_faultlogs: dict[str, str] = {}
        self._empty_faultlogs: set[str] = set()
        self._foreign_faultlogs: set[str] = set()
        self._faultlog_dir_exists: bool | None = None
        self._crash_source: str | None = None
        self.faultlog_list_errors: int = 0
        self.faultlog_read_errors: int = 0
        self._helper_installed: bool = False
        self._helper_env_set: bool = False
        self._obs_bundle: str = ""
        self._obs_throttle: int = 0
        self._obs_throttle_cur: int = -1

    def _resolved_hdc_bin(self) -> str:
        if self.hdc_bin:
            return self.hdc_bin
        rc, out = self._run_host(
            "command -v hdc || ls /data3/syang75/weaver-emulator/hdc "
            "/data3/syang75/odin/toolchain/command-line-tools/sdk/default/openharmony/toolchains/hdc "
            "2>/dev/null | head -n 1",
            timeout=15,
            allow_retry=True,
        )
        found = out.splitlines()[0].strip() if (rc == 0 and out.strip()) else "hdc"
        self.hdc_bin = found or "hdc"
        return self.hdc_bin

    # ------------------------------------------------------------------ transport
    def _ensure_persistent_shell(self) -> tuple[subprocess.Popen, int]:
        if self._shell_proc is not None and self._shell_proc.poll() is None and self._pty_master is not None:
            return self._shell_proc, self._pty_master
        self.close()
        master_fd, slave_fd = pty.openpty()
        try:
            import fcntl
            import struct
            import termios

            fcntl.ioctl(master_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 200, 4096, 0, 0))
        except (OSError, ImportError):
            pass
        proc = subprocess.Popen(
            [self._resolved_hdc_bin(), "-t", self.target, "shell"],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
            start_new_session=True,
        )
        os.close(slave_fd)
        self._shell_proc = proc
        self._pty_master = master_fd
        time.sleep(0.5)
        self._drain_fd(master_fd)
        self._helper_installed = False
        self._helper_env_set = False
        return proc, master_fd

    def _install_helper(self) -> None:
        if self._helper_installed and self._helper_env_set:
            return
        body = self.OBS_HELPER_BODY
        b = shlex.quote(self._obs_bundle)
        rc, out = self._persistent_shell_exec(
            f"cat > {self.OBS_HELPER} <<'HDK_EOF'\n{body}HDK_EOF\n"
            f"export HDK_B={b} HDK_T={int(self._obs_throttle)} HDK_L={self.layout_tmp}\necho done",
            timeout=30,
        )
        if "done" not in out:
            raise DeviceError(f"cannot install observation helper: rc={rc} {out[-200:]}")
        self._helper_installed = True
        self._helper_env_set = True

    def _persistent_shell_exec(self, shell_cmd: str, timeout: float = 30.0) -> tuple[int, str]:
        proc, fd = self._ensure_persistent_shell()
        tag = uuid.uuid4().hex[:12]
        begin = f"__HDK_B_{tag}__"
        end = f"__HDK_E_{tag}__"
        payload = f'echo __HDK_B_"{tag}"__\n{shell_cmd}\necho __HDK_E_"{tag}"__:$?\n'.encode("utf-8")
        try:
            os.write(fd, payload)
        except OSError:
            self.close()
            proc, fd = self._ensure_persistent_shell()
            os.write(fd, payload)

        buf = bytearray()
        deadline = time.time() + timeout
        begin_b = (begin + "\n").encode()
        end_b = (end + ":").encode()
        seen_begin = False
        body_start = 0
        while time.time() < deadline:
            rem = max(0.02, min(0.5, deadline - time.time()))
            r, _, _ = select.select([fd], [], [], rem)
            if not r:
                if proc.poll() is not None:
                    break
                continue
            try:
                chunk = os.read(fd, 262144)
            except OSError:
                break
            if not chunk:
                break
            buf.extend(chunk.replace(b"\r", b""))
            if not seen_begin:
                idx = buf.find(begin_b)
                if idx == -1:
                    continue
                seen_begin = True
                body_start = idx + len(begin_b)
            idx = buf.find(end_b, body_start)
            if idx != -1:
                nl = buf.find(b"\n", idx)
                if nl != -1:
                    rc_txt = bytes(buf[idx + len(end_b) : nl]).strip().decode("ascii", "ignore")
                    try:
                        rc = int(rc_txt)
                    except ValueError:
                        rc = 0
                    return rc, bytes(buf[body_start:idx]).decode("utf-8", "ignore").strip()
        if os.environ.get("HDK_DEBUG_SHELL") or os.environ.get("APE_DEBUG_SHELL"):
            sys.stderr.write(f"[hdk.debug] timeout buf={bytes(buf[-600:])!r}\n")
        self.close()
        return 124, "TIMEOUT"

    def _run_host(self, cmd: str, timeout: float = 60.0, allow_retry: bool = True) -> tuple[int, str]:
        if self.ssh_host is None:
            proc = subprocess.run(
                ["bash", "-c", cmd], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout
            )
            return proc.returncode, (proc.stdout + proc.stderr).strip()
        full = [
            "ssh",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=20",
            "-o", "ControlPath=none",
            self.ssh_host,
            cmd,
        ]
        attempts = 3 if allow_retry else 1
        last = "SSH_FAILED"
        for attempt in range(attempts):
            try:
                proc = subprocess.run(full, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
                out = (proc.stdout + proc.stderr).strip()
                if proc.returncode == 255 and attempt + 1 < attempts:
                    last = out
                    time.sleep(2.0 * (attempt + 1))
                    continue
                return proc.returncode, out
            except subprocess.TimeoutExpired:
                last = "TIMEOUT"
                if not allow_retry:
                    break
        return 255, last

    def hdc(self, *args: str, timeout: float = 45.0, allow_retry: bool = True) -> tuple[int, str]:
        hdc_bin = self._resolved_hdc_bin()
        cmd = f"{shlex.quote(hdc_bin)} -t {shlex.quote(self.target)} " + " ".join(shlex.quote(a) for a in args)
        rc, out = self._run_host(cmd, timeout=timeout, allow_retry=allow_retry)
        if allow_retry and ("Bind tartget session is dead" in out or "Connect server failed" in out):
            self._run_host(
                f"{shlex.quote(hdc_bin)} tconn {shlex.quote(self.target)} -remove; "
                f"{shlex.quote(hdc_bin)} tconn {shlex.quote(self.target)}",
                timeout=20,
                allow_retry=True,
            )
            rc, out = self._run_host(cmd, timeout=timeout, allow_retry=False)
        return rc, out

    def shell(self, shell_cmd: str, timeout: float = 30.0, allow_retry: bool = True) -> tuple[int, str]:
        if self._hvc_addr() is not None:
            return self._hvc_exec(shell_cmd, timeout=int(timeout))
        if self.ssh_host is None:
            return self._persistent_shell_exec(shell_cmd, timeout=timeout)
        return self.hdc("shell", shell_cmd, timeout=timeout, allow_retry=allow_retry)

    # ------------------------------------------------------------------ device state
    def is_ready(self) -> bool:
        try:
            rc, out = self.shell(f"uitest dumpLayout -p {self.layout_tmp} >/dev/null 2>&1 && echo HDK_READY", timeout=15)
        except Exception:
            return False
        return rc == 0 and "HDK_READY" in out

    @staticmethod
    def _is_unlocked_status(status_text: str) -> bool:
        on_ok = bool(re.search(r"screenState\s*[:=]\s*true\b", status_text, re.IGNORECASE))
        unlocked_ok = bool(re.search(r"screenLocked\s*[:=]\s*false\b", status_text, re.IGNORECASE))
        return on_ok and unlocked_ok

    def _display_bounds(self) -> tuple[int, int, int, int] | None:
        lay = self.dump_layout()
        if not lay:
            return None
        root_b = lay.get("attributes", {}).get("bounds", "")
        nums = [int(x) for x in re.findall(r"-?\d+", root_b)]
        if len(nums) == 4 and nums[0] == 0 and nums[1] == 0 and nums[2] > nums[0] and nums[3] > nums[1]:
            return (nums[0], nums[1], nums[2], nums[3])
        return None

    def wake_and_unlock(self) -> None:
        """Wake screen using stock power-shell; emulator-only services are strictly opt-in."""
        for _ in range(3):
            _, st = self.shell("hidumper -s 3704 -a '-all' | grep -E 'screenState|screenLocked'", timeout=15)
            if self._is_unlocked_status(st):
                return
            wake_parts = ["power-shell wakeup"]
            if self.emulator_wake:
                wake_parts = [
                    "power-shell setmode 602",
                    "power-shell wakeup",
                    "begetctl start_service qemu_display_wake 2>/dev/null || true",
                    "begetctl start_service qemu_keep_awake 2>/dev/null || true",
                ]
                bounds = self._display_bounds()
                if bounds is not None:
                    x1, y1, x2, y2 = bounds
                    cx = (x1 + x2) // 2
                    h = y2 - y1
                    wake_parts.append(f"uitest uiInput swipe {cx} {int(y1 + h * 0.92)} {cx} {int(y1 + h * 0.15)} 1200")
            wake_parts.append("aa force-stop com.huawei.hmos.superhub >/dev/null 2>&1 || true")
            wake_parts.append("sleep 1.0")
            self.shell("; ".join(wake_parts), timeout=25)

    def install_hap_path(self, host_path: str) -> tuple[bool, str]:
        rc, out = self.hdc("install", "-r", host_path, timeout=300)
        low = out.lower()
        ok = (rc == 0) and ("install bundle successfully" in low) and ("error:" not in low) and ("fail" not in low)
        return ok, out

    def reset_app(self, bundle: str) -> None:
        """Force-stop and clear target app data; reject non-zero rc OR failure text."""
        b = shlex.quote(bundle)
        rc, out = self.shell(
            f"(aa force-stop com.huawei.hmos.superhub >/dev/null 2>&1 || true); "
            f"(aa force-stop com.huawei.hmos.inputmethod >/dev/null 2>&1 || true); "
            f"aa force-stop {b} && bm clean -n {b} -d",
            timeout=25,
        )
        low = out.lower()
        has_err = "error:" in low or "fail" in low
        if rc != 0 or has_err or "clean bundle data files successfully" not in low:
            raise DeviceError(f"reset_app failed for {bundle} rc={rc}: {out[-200:]}")

    def start_ability_checked(self, bundle: str, ability: str) -> bool:
        for _ in range(3):
            rc, out = self.shell(
                f"(aa force-stop com.huawei.hmos.superhub >/dev/null 2>&1 || true); "
                f"aa start -b {shlex.quote(bundle)} -a {shlex.quote(ability)}",
                timeout=20,
            )
            if rc == 0 and "start ability successfully" in out:
                return True
            self.wake_and_unlock()
        return False

    # ------------------------------------------------------------------ layout & crash oracle
    @staticmethod
    def _layout_shell(tmp: str) -> str:
        q = shlex.quote(tmp)
        return f"(uitest dumpLayout -p {q} >/dev/null 2>&1 && echo __APE_LAYOUT__ && cat {q}) || true"

    @staticmethod
    def _extract_json(out: str) -> dict | None:
        idx = out.find("{")
        if idx == -1:
            return None
        jend = out.rfind("}")
        if jend <= idx:
            return None
        try:
            return json.loads(out[idx : jend + 1])
        except json.JSONDecodeError:
            return None

    def dump_layout(self) -> dict | None:
        rc, out = self.shell(f"uitest dumpLayout -p {self.layout_tmp} >/dev/null 2>&1 && cat {self.layout_tmp}", timeout=20)
        return self._extract_json(out) if rc == 0 else None

    @staticmethod
    def _bundle_matches_module(module: str, bundle: str) -> bool:
        return bundle_matches_module(module, bundle)

    def _list_faultlog_files(self, bundle: str, strict: bool = False) -> list[str]:
        cmd = f"if [ -d {shlex.quote(FAULTLOG_DIR)} ]; then ls -1 {shlex.quote(FAULTLOG_DIR)}/; else echo __APE_NO_FAULTDIR__; fi"
        rc, out = self.shell(cmd, timeout=15)
        if rc != 0:
            self.faultlog_list_errors += 1
            if strict:
                raise DeviceError(f"failed to list faultlogs rc={rc}: {out[-200:]}")
            return []
        if "__APE_NO_FAULTDIR__" in out:
            self._faultlog_dir_exists = False
            if self._crash_source == "files":
                # Already-locked FAULTLOG_DIR disappeared mid-run -> report monitor error
                self.faultlog_list_errors += 1
                if strict:
                    raise DeviceError(f"locked faultlog directory disappeared: {FAULTLOG_DIR}")
            return []
        self._faultlog_dir_exists = True
        res = []
        for ln in out.splitlines():
            name = ln.strip()
            if not name:
                continue
            if (name.startswith("jscrash-") or name.startswith("cppcrash-")) and (
                f"-{bundle}-" in name or f"-{bundle}:" in name or name.endswith(f"-{bundle}")
            ):
                res.append(name)
        return sorted(res)

    def _read_hilog_appkit_crashes_checked(
        self,
        bundle: str,
        strict: bool = False,
        *,
        include_pending_headers: bool = False,
    ) -> tuple[bool, dict[str, str]]:
        tmp = f"/data/local/tmp/hdk_appkit_{os.getpid()}_{uuid.uuid4().hex[:6]}.tmp"
        rc, out = self.shell(
            f"(hilog -x -L E -T AppKit > {tmp}; hrc=$?; "
            f'if [ "$hrc" -ne 0 ]; then rm -f {tmp}; exit "$hrc"; fi; '
            f"grep -F {shlex.quote('/' + bundle)} {tmp}; grc=$?; rm -f {tmp}; "
            f'if [ "$grc" -eq 0 ] || [ "$grc" -eq 1 ]; then exit 0; else exit "$grc"; fi)',
            timeout=20,
        )
        if rc != 0:
            self.faultlog_list_errors += 1
            if strict:
                raise DeviceError(f"failed to read hilog AppKit crashes rc={rc}: {out[-200:]}")
            return False, {}
        return True, parse_appkit_hilog_crashes(out, bundle, include_pending_headers=include_pending_headers)

    def list_hilog_appkit_crashes(self, bundle: str, strict: bool = False) -> dict[str, str]:
        _, parsed = self._read_hilog_appkit_crashes_checked(bundle, strict=strict)
        return parsed

    def list_fatal_faultlogs(self, bundle: str, strict: bool = False) -> list[str]:
        """List fatal faultlogs for ``bundle`` using ``FAULTLOG_DIR`` exclusively when present,
        falling back exclusively to OpenHarmony ``AppKit`` ``hilog`` when ``FAULTLOG_DIR`` is absent.

        When ``strict=True`` (baseline initialization), locks ``self._crash_source`` to either
        ``"files"`` or ``"hilog"`` so mid-run directory state changes can never switch to an
        unbaselined source or mix sources.
        """
        if self._crash_source == "hilog":
            _, hilog_map = self._read_hilog_appkit_crashes_checked(
                bundle, strict=strict, include_pending_headers=strict
            )
            return sorted(hilog_map.keys())
        files = self._list_faultlog_files(bundle, strict=strict)
        if self._crash_source == "files":
            return files
        if self._faultlog_dir_exists is False:
            ok, hilog_map = self._read_hilog_appkit_crashes_checked(
                bundle, strict=strict, include_pending_headers=strict
            )
            if strict and ok:
                self._crash_source = "hilog"
            return sorted(hilog_map.keys())
        if strict:
            self._crash_source = "files"
        return files

    def _read_faultlog_checked(self, name: str) -> tuple[bool, str]:
        rc, out = self.shell(f"cat {shlex.quote(FAULTLOG_DIR + '/' + name)} 2>/dev/null", timeout=20)
        if rc != 0:
            self.faultlog_read_errors += 1
            return False, ""
        return True, out

    def collect_new_crashes(
        self,
        bundle: str,
        known: set[str],
        wait_s: float = 0.0,
        finalize_pending: bool = False,
    ) -> list[CrashInfo]:
        """Consume new fatal faultlogs belonging to ``bundle`` with two-read stability."""
        deadline = time.time() + max(0.0, wait_s)
        found: list[CrashInfo] = []
        pending_incomplete: dict[str, CrashInfo] = {}
        finalize_rechecked = False
        while True:
            use_hilog = self._crash_source == "hilog"
            use_files = self._crash_source != "hilog"
            listed = [n for n in self._list_faultlog_files(bundle, strict=False) if n not in known] if use_files else []
            if self._crash_source is None and self._faultlog_dir_exists is False:
                use_hilog = True
                use_files = False
            pending_files = (
                {n for n in self._pending_faultlogs if n not in known and not n.startswith("hilog-jscrash-")}
                if use_files
                else set()
            )
            pending_hilog = (
                {n for n in self._pending_faultlogs if n not in known and n.startswith("hilog-jscrash-")}
                if use_hilog
                else set()
            )
            names = sorted(set(listed) | pending_files)
            all_stable = True
            for name in names:
                ok_read, raw = self._read_faultlog_checked(name)
                prev = self._pending_faultlogs.get(name)
                if not ok_read or not raw:
                    if finalize_pending and prev:
                        raw = prev
                        is_stable = False
                    else:
                        if ok_read and not raw:
                            self._empty_faultlogs.add(name)
                        all_stable = False
                        continue
                else:
                    self._empty_faultlogs.discard(name)
                    is_stable = prev is not None and prev == raw
                    self._pending_faultlogs[name] = raw

                p = parse_faultlog(raw, filename=name)
                if not self._bundle_matches_module(p["module"], bundle):
                    module_line_complete = bool(re.search(r"(?m)^\s*Module name:[^\n]*\n\s*\S", raw))
                    is_target_prefix = bool(p["module"]) and bundle.startswith(p["module"]) and not module_line_complete
                    if p["module"] and not is_target_prefix and (is_stable or (finalize_pending and time.time() >= deadline)):
                        known.add(name)
                        self._pending_faultlogs.pop(name, None)
                        pending_incomplete.pop(name, None)
                        self._foreign_faultlogs.add(name)
                        continue
                    if finalize_pending and (not p["module"] or is_target_prefix):
                        ci = CrashInfo(
                            bundle=bundle,
                            error_name=p["error_name"],
                            error_message=p["error_message"],
                            stacktrace=p["stacktrace"],
                            raw=raw,
                            faultlog=name,
                            fault_type=p["fault_type"],
                            pid=p["pid"],
                            timestamp=p["timestamp"],
                            stack_confirmed=False,
                        )
                        pending_incomplete[name] = ci
                        all_stable = False
                        continue
                    all_stable = False
                    continue
                ci = CrashInfo(
                    bundle=bundle,
                    error_name=p["error_name"],
                    error_message=p["error_message"],
                    stacktrace=p["stacktrace"],
                    raw=raw,
                    faultlog=name,
                    fault_type=p["fault_type"],
                    pid=p["pid"],
                    timestamp=p["timestamp"],
                    stack_confirmed=bool(is_stable),
                )
                if ci.has_stack and is_stable and normalize_error_name(ci.error_name):
                    known.add(name)
                    self._pending_faultlogs.pop(name, None)
                    pending_incomplete.pop(name, None)
                    found.append(ci)
                else:
                    ci.stack_confirmed = False
                    pending_incomplete[name] = ci
                    all_stable = False

            poll_hilog = use_hilog
            newly_seen_hilog = False
            if poll_hilog:
                ok_hilog, hilog_map = self._read_hilog_appkit_crashes_checked(bundle, strict=False)
                hilog_names = sorted((set(hilog_map.keys()) | pending_hilog) - known) if ok_hilog else sorted(pending_hilog - known)
                for name in hilog_names:
                    raw = hilog_map.get(name, "") if ok_hilog else ""
                    prev = self._pending_faultlogs.get(name)
                    if not raw:
                        if finalize_pending and prev:
                            raw = prev
                            is_stable = False
                        else:
                            all_stable = False
                            continue
                    else:
                        if prev is None:
                            newly_seen_hilog = True
                        is_stable = prev is not None and prev == raw
                        self._pending_faultlogs[name] = raw

                    p = parse_faultlog(raw, filename=name)
                    closed = is_hilog_block_closed(raw)
                    ci = CrashInfo(
                        bundle=bundle,
                        error_name=p["error_name"],
                        error_message=p["error_message"],
                        stacktrace=p["stacktrace"],
                        raw=raw,
                        faultlog=name,
                        fault_type=p["fault_type"],
                        pid=p["pid"],
                        timestamp=p["timestamp"],
                        stack_confirmed=bool(is_stable and closed),
                    )
                    if ci.has_stack and is_stable and closed and normalize_error_name(ci.error_name):
                        known.add(name)
                        self._pending_faultlogs.pop(name, None)
                        pending_incomplete.pop(name, None)
                        found.append(ci)
                    else:
                        ci.stack_confirmed = False
                        pending_incomplete[name] = ci
                        all_stable = False

            if found and all_stable and not pending_incomplete and not finalize_pending:
                return found
            if time.time() >= deadline:
                if finalize_pending and newly_seen_hilog and not finalize_rechecked:
                    finalize_rechecked = True
                    time.sleep(0.35)
                    continue
                if finalize_pending:
                    for name, ci in pending_incomplete.items():
                        known.add(name)
                        self._pending_faultlogs.pop(name, None)
                        self._empty_faultlogs.discard(name)
                        found.append(ci)
                    for name in sorted(self._empty_faultlogs):
                        if name not in known and name not in pending_incomplete:
                            self.faultlog_read_errors += 1
                            known.add(name)
                    self._empty_faultlogs.clear()
                elif wait_s > 0:
                    for ci in pending_incomplete.values():
                        found.append(ci)
                return found
            time.sleep(0.35)

    def collect_crash(self, bundle: str, known: set[str] | None = None, wait_s: float = 4.0) -> CrashInfo | None:
        k = known if known is not None else set()
        crashes = self.collect_new_crashes(bundle, k, wait_s=wait_s)
        return crashes[-1] if crashes else None

    # ------------------------------------------------------------------ batched step & observe
    @staticmethod
    def _quote_sq(text: str) -> str:
        return "'" + text.replace("'", "'\\''") + "'"

    @staticmethod
    def _split_top_level_and(cmd: str) -> list[str]:
        parts: list[str] = []
        cur: list[str] = []
        in_sq = False
        in_dq = False
        i = 0
        n = len(cmd)
        while i < n:
            ch = cmd[i]
            if ch == "'" and not in_dq:
                in_sq = not in_sq
                cur.append(ch)
                i += 1
            elif ch == '"' and not in_sq:
                in_dq = not in_dq
                cur.append(ch)
                i += 1
            elif not in_sq and not in_dq and cmd[i : i + 2] == "&&":
                seg = "".join(cur).strip()
                if seg:
                    parts.append(seg)
                cur = []
                i += 2
            else:
                cur.append(ch)
                i += 1
        tail = "".join(cur).strip()
        if tail:
            parts.append(tail)
        return parts or ["true"]

    def _action_lines(self, action_cmd: str) -> list[str]:
        if not action_cmd:
            return ["export HDK_ACT=true"]
        pieces = self._split_top_level_and(action_cmd)
        segs: list[str] = []
        cur = ""
        for piece in pieces:
            cand = f"{cur} && {piece}" if cur else piece
            if len(cand) > 65 and cur:
                segs.append(cur)
                cur = piece
            else:
                cur = cand
        if cur or not segs:
            segs.append(cur or "true")
        lines = [f"export HDK_ACT={self._quote_sq(segs[0])}"]
        for seg in segs[1:]:
            lines.append(f'HDK_ACT="$HDK_ACT && "{self._quote_sq(seg)}')
        return lines

    def _observe_shell(self, action_cmd: str | None, bundle: str, throttle_ms: int) -> str:
        if self.ssh_host is None:
            self._obs_bundle = bundle
            self._obs_throttle = throttle_ms
            self._install_helper()
            lines = self._action_lines(action_cmd or "true")
            if int(throttle_ms) != int(self._obs_throttle_cur):
                lines.insert(0, f"export HDK_T={int(throttle_ms)}")
                self._obs_throttle_cur = int(throttle_ms)
            lines.append(f"sh {self.OBS_HELPER}")
            return "\n".join(lines)
        tmp = self.layout_tmp
        act = action_cmd or "true"
        return (
            f"({act}) >/dev/null 2>&1; echo __APE_ACT_RC__:$?; sleep {throttle_ms / 1000:.3f}; "
            f'if [ -n "$(pidof com.huawei.hmos.inputmethod 2>/dev/null)" ]; then aa force-stop com.huawei.hmos.inputmethod >/dev/null 2>&1 || true; fi; '
            f"PID=$(pidof {shlex.quote(bundle)}); "
            f'if [ -z "$PID" ]; then echo __APE_DEAD__; else {self._layout_shell(tmp)}; fi'
        )

    @staticmethod
    def _parse_act_rc(out: str) -> bool:
        header = out.split("__APE_LAYOUT__", 1)[0]
        lines = re.findall(r"(?m)^__APE_ACT_RC__:(.*)$", header)
        return len(lines) == 1 and lines[0].strip() == "0"

    def _run_obs(
        self,
        shell_line: str,
        bundle: str,
        known_faultlogs: set[str] | None,
        throttle_ms: int,
        timeout: float,
        allow_retry: bool = True,
    ) -> tuple[bool, dict | None, list[CrashInfo], bool]:
        rc, out = self.shell(shell_line, timeout=timeout, allow_retry=allow_retry)
        if rc != 0:
            raise DeviceError(f"observation failed rc={rc}: {out[-200:]}")
        injected_ok = self._parse_act_rc(out)
        known = known_faultlogs if known_faultlogs is not None else set()
        if "__APE_DEAD__" in out.split("__APE_LAYOUT__")[0]:
            crashes = self.collect_new_crashes(bundle, known, wait_s=4.0)
            return False, None, crashes, injected_ok
        crashes = self.collect_new_crashes(bundle, known, wait_s=0.0)
        if "__APE_LAYOUT__" not in out:
            return True, None, crashes, injected_ok
        return True, self._extract_json(out.split("__APE_LAYOUT__", 1)[1]), crashes, injected_ok

    def step_and_observe(
        self,
        action_cmd: str,
        bundle: str,
        throttle_ms: int,
        known_faultlogs: set[str] | None = None,
    ) -> tuple[bool, dict | None, list[CrashInfo], bool]:
        return self._run_obs(
            self._observe_shell(action_cmd, bundle, throttle_ms),
            bundle,
            known_faultlogs,
            throttle_ms,
            max(25, throttle_ms / 1000 + 25),
            allow_retry=False,
        )

    def observe_state(
        self,
        bundle: str,
        throttle_ms: int = 0,
        known_faultlogs: set[str] | None = None,
    ) -> tuple[bool, dict | None, list[CrashInfo]]:
        alive, layout, crashes, _ = self._run_obs(
            self._observe_shell(None, bundle, throttle_ms),
            bundle,
            known_faultlogs,
            throttle_ms,
            25,
            allow_retry=True,
        )
        return alive, layout, crashes

    # ------------------------------------------------------------------ uitest uiInput builders
    @staticmethod
    def click_cmd(x: int, y: int) -> str:
        return f"uitest uiInput click {int(x)} {int(y)}"

    @staticmethod
    def long_click_cmd(x: int, y: int) -> str:
        return f"uitest uiInput longClick {int(x)} {int(y)}"

    @staticmethod
    def key_cmd(name: str) -> str:
        return f"uitest uiInput keyEvent {shlex.quote(name)}"

    @staticmethod
    def swipe_cmd(x1: int, y1: int, x2: int, y2: int, velocity: int = 600) -> str:
        return f"uitest uiInput swipe {int(x1)} {int(y1)} {int(x2)} {int(y2)} {int(velocity)}"

    @staticmethod
    def text_cmd(text: str) -> str:
        chunks = re.findall(r"[0-9]+|[^0-9]+", text) or [text]
        parts = [f"uitest uiInput text {shlex.quote(c)} && uitest uiInput keyEvent 2054" for c in chunks]
        parts.append("(aa force-stop com.huawei.hmos.inputmethod >/dev/null 2>&1 || true)")
        return " && ".join(parts)

    @staticmethod
    def clear_focus_cmd(x: int, y: int) -> str:
        return (
            f"uitest uiInput click {int(x)} {int(y)} && "
            f"uitest uiInput keyEvent 2072 2017 && "
            f"uitest uiInput keyEvent 2055"
        )

    @staticmethod
    def hide_ime_cmd() -> str:
        return "uitest uiInput keyEvent Back"
