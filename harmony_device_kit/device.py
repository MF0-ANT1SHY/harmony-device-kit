"""Unified HarmonyOS device driver for KVM emulators and real devices (HDC + PTY + HVC + uitest)."""

from __future__ import annotations

import base64
import json
import os
import pty
import re
import select
import shlex
import socket
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from harmony_device_kit.capabilities import DeviceCapabilities, probe_capabilities

DEFAULT_REMOTE_HDC = "/data3/syang75/weaver-emulator/hdc"
DEFAULT_STAGING_DIR = "/data3/syang75/hdk-haps"

_HILOG_LEVELS: frozenset[str] = frozenset({"D", "I", "W", "E", "F"})
_TCP_TARGET_RE = re.compile(r"^[^:\s]+:\d+$")


def is_tcp_target(target: str) -> bool:
    """Return True if `target` looks like a TCP `host:port` HDC address (vs USB serial)."""
    return bool(_TCP_TARGET_RE.match(target.strip()))


def filter_hilog_crash_lines(raw_hilog: str, bundle_name: str, start_ts: str = "") -> str:
    """Filter raw `hilog -x` lines by run-start timestamp and exact literal emitting tag field.

    Runs in Python on the host (HarmonyOS BusyBox/Toybox guests do not ship `awk`).
    Supports both `MM-DD HH:MM:SS.mmm PID TID LEVEL TAG: msg` and `MM-DD HH:MM:SS.mmm PID-TID LEVEL TAG: msg`.
    Never matches bundle names appearing only in the message body.
    """
    appkit_lines: list[str] = []
    ark_lines: list[str] = []

    for line in raw_hilog.splitlines():
        parts = line.split(None, 6)
        if len(parts) < 6:
            continue
        ts = f"{parts[0]} {parts[1]}"
        if start_ts and ts < start_ts:
            continue

        if parts[3] in _HILOG_LEVELS:
            tag_field = parts[4]
            msg_start_idx = line.find(tag_field) + len(tag_field)
        elif parts[4] in _HILOG_LEVELS:
            tag_field = parts[5]
            msg_start_idx = line.find(tag_field) + len(tag_field)
        else:
            continue

        norm_tag = tag_field[:-1] if tag_field.endswith(":") else tag_field
        segs = norm_tag.split("/")
        if len(segs) < 2 or segs[-2] != bundle_name:
            continue
        emitter = segs[-1]
        if emitter not in ("AppKit", "ArkCompiler"):
            continue

        body = line[msg_start_idx:].lstrip(" ")
        if emitter == "AppKit":
            appkit_lines.append(body)
        elif "Error" in body or " at " in body or body.lstrip().startswith("at "):
            ark_lines.append(body)

    chosen = appkit_lines if appkit_lines else ark_lines
    return "\n".join(chosen).strip()


@dataclass
class HarmonyDevice:
    """Unified driver for HarmonyOS ARM64 KVM emulators and physical USB/TCP devices.

    Transport priority (when `ssh_host` is None):
      1. Direct HVC virtio-console (`use_hvc=True`, local KVM emulators only)
      2. Persistent PTY-backed `hdc -t <target> shell` (~50ms command latency,
         echo-proof readiness handshake, self-healing TCP `tconn` on reconnect)
    When `ssh_host` is set, commands are multiplexed over SSH ControlMaster.
    """

    target: str  # e.g. "127.0.0.1:19500" (emulator/TCP) or USB serial (real device)
    ssh_host: Optional[str] = None
    hdc_bin: str = DEFAULT_REMOTE_HDC
    staging_dir: str = DEFAULT_STAGING_DIR
    use_hvc: bool = False
    is_emulator: Optional[bool] = None  # Auto-detected via target / capabilities if None
    _shell_proc: Optional[subprocess.Popen] = field(default=None, init=False, repr=False)
    _pty_master: Optional[int] = field(default=None, init=False, repr=False)
    _hvc_sock: Optional[socket.socket] = field(default=None, init=False, repr=False)
    _capabilities: Optional[DeviceCapabilities] = field(default=None, init=False, repr=False)
    _run_marker: str = field(default="", init=False, repr=False)
    _run_start_ts: str = field(default="", init=False, repr=False)

    @property
    def is_tcp_target(self) -> bool:
        return is_tcp_target(self.target)

    def capabilities(self, refresh: bool = False) -> DeviceCapabilities:
        """Return (and cache) probed runtime capabilities for this device."""
        if self._capabilities is None or refresh:
            self._capabilities = probe_capabilities(self)
            if self.is_emulator is None:
                self.is_emulator = self._capabilities.is_emulator
        return self._capabilities

    def _effective_is_emulator(self) -> bool:
        if self.is_emulator is not None:
            return self.is_emulator
        if self._capabilities is not None:
            return self._capabilities.is_emulator
        return self.is_tcp_target

    # ---- Optional direct HVC virtio-console transport (local KVM emulators) ----

    def _hvc_addr(self) -> Optional[tuple[str, int]]:
        if not self.use_hvc or self.ssh_host is not None or not self.is_tcp_target:
            return None
        host, port_s = self.target.rsplit(":", 1)
        try:
            return host, int(port_s) + 1
        except ValueError:
            return None

    def _ensure_hvc(self) -> socket.socket:
        if self._hvc_sock is not None:
            return self._hvc_sock
        addr = self._hvc_addr()
        assert addr is not None
        sock = socket.create_connection(addr, timeout=5.0)
        sock.setblocking(False)
        self._hvc_sock = sock
        self._drain_hvc(sock)
        sock.sendall(
            b"\nexport PATH=/system/bin:/bin:/sbin:/vendor/bin:$PATH; stty -echo 2>/dev/null; echo __HDK_HVC_READY__\n"
        )
        deadline = time.time() + 3.0
        buf = bytearray()
        while time.time() < deadline:
            r, _, _ = select.select([sock], [], [], 0.2)
            if not r:
                continue
            try:
                chunk = sock.recv(65536)
            except OSError:
                break
            if not chunk:
                break
            buf.extend(chunk.replace(b"\r", b""))
            if b"__HDK_HVC_READY__\n" in buf:
                break
        self._drain_hvc(sock)
        return sock

    @staticmethod
    def _drain_hvc(sock: socket.socket) -> None:
        while True:
            r, _, _ = select.select([sock], [], [], 0.03)
            if not r:
                break
            try:
                if not sock.recv(65536):
                    break
            except OSError:
                break

    def _hvc_exec(self, shell_cmd: str, timeout: int = 30) -> tuple[int, str]:
        for attempt in range(2):
            try:
                sock = self._ensure_hvc()
                start_tag = f"__HDK_B_{uuid.uuid4().hex[:8]}__"
                end_tag = f"__HDK_E_{uuid.uuid4().hex[:8]}__"
                payload = f"echo {start_tag}\n{shell_cmd}\necho {end_tag}:$?\n".encode("utf-8")
                sock.sendall(payload)
            except OSError:
                self.close()
                if attempt == 0:
                    continue
                return 255, "HVC_CONNECT_ERR"

            buf = bytearray()
            deadline = time.time() + timeout
            start_b = f"{start_tag}\n".encode("utf-8")
            end_b = f"{end_tag}:".encode("utf-8")
            while time.time() < deadline:
                rem = max(0.05, min(0.3, deadline - time.time()))
                r, _, _ = select.select([sock], [], [], rem)
                if not r:
                    continue
                try:
                    chunk = sock.recv(65536)
                except OSError:
                    break
                if not chunk:
                    break
                buf.extend(chunk.replace(b"\r", b""))
                sidx = buf.find(start_b)
                if sidx == -1:
                    continue
                body_start = sidx + len(start_b)
                eidx = buf.find(end_b, body_start)
                if eidx != -1:
                    nl = buf.find(b"\n", eidx)
                    if nl != -1:
                        out_bytes = bytes(buf[body_start:eidx])
                        rc_bytes = bytes(buf[eidx + len(end_b) : nl]).strip()
                        try:
                            rc = int(rc_bytes.decode("ascii", "ignore"))
                        except ValueError:
                            rc = 0
                        return rc, out_bytes.decode("utf-8", "ignore").strip()
            self.close()
            if attempt == 0:
                continue
        return 124, "TIMEOUT"

    # ---- Persistent PTY `hdc shell` transport (emulators + real USB/TCP devices) ----

    def _ensure_persistent_shell(self) -> tuple[subprocess.Popen, int]:
        if self._shell_proc is not None and self._shell_proc.poll() is None and self._pty_master is not None:
            return self._shell_proc, self._pty_master
        self.close()
        # Self-heal TCP target registration (never invoke tconn on USB real-device serials)
        if self.is_tcp_target:
            self._run_host(f"{shlex.quote(self.hdc_bin)} tconn {shlex.quote(self.target)}", timeout=10)
        master_fd, slave_fd = pty.openpty()
        proc = subprocess.Popen(
            [self.hdc_bin, "-t", self.target, "shell"],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
        )
        os.close(slave_fd)
        self._shell_proc = proc
        self._pty_master = master_fd

        # Echo-proof readiness handshake (handles high host load & slow qemu-x86_64 hdc startup)
        ready_tag = f"__HDK_READY_{uuid.uuid4().hex[:8]}__"
        ready_bytes = ready_tag.encode("utf-8")
        deadline = time.time() + 15.0
        buf = bytearray()
        sent_probe = False
        ready = False
        next_probe = time.time() + 0.35
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            if time.time() >= next_probe:
                try:
                    os.write(master_fd, f"stty -echo; echo {ready_tag}\n".encode("utf-8"))
                except OSError:
                    break
                sent_probe = True
                next_probe = time.time() + 1.5
            r, _, _ = select.select([master_fd], [], [], 0.2)
            if r:
                try:
                    chunk = os.read(master_fd, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                buf.extend(chunk.replace(b"\r", b""))
                if sent_probe:
                    for line in buf.split(b"\n")[:-1]:
                        stripped = line.strip()
                        if stripped == ready_bytes or stripped in (
                            b"# " + ready_bytes,
                            b"$ " + ready_bytes,
                        ):
                            ready = True
                            break
                    if ready:
                        break
        if not ready:
            self.close()
            raise RuntimeError(f"Persistent HDC shell failed readiness handshake for {self.target}")
        self._drain_fd(master_fd)
        return proc, master_fd

    def close(self) -> None:
        if self._hvc_sock is not None:
            try:
                self._hvc_sock.close()
            except OSError:
                pass
            self._hvc_sock = None
        if self._shell_proc is not None:
            try:
                self._shell_proc.kill()
                self._shell_proc.wait(timeout=2)
            except Exception:
                pass
            self._shell_proc = None
        if self._pty_master is not None:
            try:
                os.close(self._pty_master)
            except OSError:
                pass
            self._pty_master = None

    @staticmethod
    def _drain_fd(fd: int) -> None:
        while True:
            r, _, _ = select.select([fd], [], [], 0.05)
            if not r:
                break
            try:
                if not os.read(fd, 65536):
                    break
            except OSError:
                break

    def _persistent_shell_exec(self, shell_cmd: str, timeout: int = 30) -> tuple[int, str]:
        try:
            proc, fd = self._ensure_persistent_shell()
        except RuntimeError as exc:
            return 255, str(exc)
        tag = f"__HDK_DONE_{uuid.uuid4().hex[:10]}__"
        start_tag = f"__HDK_BEGIN_{uuid.uuid4().hex[:8]}__"
        payload = f"echo {start_tag}; {shell_cmd}\necho {tag}:$?\n".encode("utf-8")
        try:
            os.write(fd, payload)
        except OSError:
            self.close()
            try:
                proc, fd = self._ensure_persistent_shell()
                os.write(fd, payload)
            except (RuntimeError, OSError) as exc:
                return 255, str(exc)

        buf = bytearray()
        deadline = time.time() + timeout
        start_b = f"{start_tag}\n".encode("utf-8")
        marker_b = f"{tag}:".encode("utf-8")
        while time.time() < deadline:
            rem = max(0.05, min(0.4, deadline - time.time()))
            r, _, _ = select.select([fd], [], [], rem)
            if not r:
                if proc.poll() is not None:
                    break
                continue
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                break
            if not chunk:
                break
            buf.extend(chunk.replace(b"\r", b""))
            sidx = buf.find(start_b)
            if sidx == -1:
                continue
            body_start = sidx + len(start_b)
            idx = buf.find(marker_b, body_start)
            if idx != -1:
                nl = buf.find(b"\n", idx)
                if nl != -1:
                    out_bytes = bytes(buf[body_start:idx])
                    rc_bytes = bytes(buf[idx + len(marker_b) : nl]).strip()
                    try:
                        rc = int(rc_bytes.decode("ascii", "ignore"))
                    except ValueError:
                        rc = 0
                    return rc, out_bytes.decode("utf-8", "ignore").strip()
        self.close()
        return 124, "TIMEOUT"

    def _run_host(self, cmd: str, timeout: int = 60) -> tuple[int, str]:
        if self.ssh_host:
            full_cmd = [
                "ssh",
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=15",
                "-o", "ControlMaster=auto",
                "-o", "ControlPath=/tmp/hdk-ssh-%r@%h-%p",
                "-o", "ControlPersist=600",
                self.ssh_host,
                cmd,
            ]
        else:
            full_cmd = ["bash", "-c", cmd]
        for attempt in range(2):
            try:
                proc = subprocess.run(
                    full_cmd,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                )
                out = (proc.stdout + proc.stderr).strip()
                if proc.returncode == 255 and attempt == 0 and self.ssh_host:
                    time.sleep(1.5)
                    continue
                return proc.returncode, out
            except subprocess.TimeoutExpired:
                if attempt == 0:
                    time.sleep(1.0)
                    continue
                return 124, "TIMEOUT"
        return 255, "SSH_FAILED"

    def hdc(self, *args: str, timeout: int = 45) -> tuple[int, str]:
        quoted = " ".join(shlex.quote(a) for a in args)
        cmd = f"{shlex.quote(self.hdc_bin)} -t {shlex.quote(self.target)} {quoted}"
        rc, out = self._run_host(cmd, timeout=timeout)
        if self.is_tcp_target and (
            "Bind tartget session is dead" in out
            or "Connect server failed" in out
            or "Target not found" in out
            or "not found" in out.lower()
        ):
            self._run_host(
                f"{shlex.quote(self.hdc_bin)} tconn {shlex.quote(self.target)} -remove >/dev/null 2>&1; "
                f"{shlex.quote(self.hdc_bin)} tconn {shlex.quote(self.target)}",
                timeout=15,
            )
            rc, out = self._run_host(cmd, timeout=timeout)
        return rc, out

    def shell(self, shell_cmd: str, timeout: int = 30) -> tuple[int, str]:
        if self._hvc_addr() is not None:
            return self._hvc_exec(shell_cmd, timeout=timeout)
        if self.ssh_host is None:
            return self._persistent_shell_exec(shell_cmd, timeout=timeout)
        return self.hdc("shell", shell_cmd, timeout=timeout)

    def run_shell_command(self, cmd: str, timeout: int = 20) -> tuple[int, str]:
        """Execute an arbitrary shell command on the HarmonyOS device."""
        return self.shell(cmd, timeout=timeout)

    def ensure_connected(self) -> bool:
        if self.is_tcp_target:
            self._run_host(f"{shlex.quote(self.hdc_bin)} tconn {shlex.quote(self.target)}", timeout=15)
        return self.is_ready()

    def is_ready(self) -> bool:
        rc, out = self.shell(
            "aa dump -l >/dev/null 2>&1 && uitest dumpLayout -p /data/local/tmp/hdk_chk.json >/dev/null 2>&1 && echo HDK_OK",
            timeout=15,
        )
        return rc == 0 and "HDK_OK" in out

    def wake_and_unlock(self) -> None:
        """Keep screen awake and unlocked (handles both KVM emulators and real devices)."""
        emu_cmds = (
            "begetctl start_service qemu_display_wake 2>/dev/null || true; "
            "begetctl start_service qemu_keep_awake 2>/dev/null || true; "
            if self._effective_is_emulator()
            else ""
        )
        for _ in range(3):
            _, st = self.shell(
                "hidumper -s 3704 -a '-all' | grep -E 'screenState|screenLocked'",
                timeout=15,
            )
            if "screenState" in st and "true" in st and "screenLocked" in st and "false" in st:
                return
            self.shell(
                f"power-shell setmode 602 2>/dev/null || true; "
                f"power-shell wakeup 2>/dev/null || true; "
                f"{emu_cmds}"
                f"uitest uiInput swipe 540 2200 540 300 1200; sleep 0.8",
                timeout=20,
            )

    def install_hap(self, local_hap: Path, remote_name: Optional[str] = None) -> tuple[bool, str]:
        local_hap = Path(local_hap)
        if self._hvc_addr() is not None:
            b64_raw = base64.b64encode(local_hap.read_bytes()).decode("ascii")
            wrapped = "\n".join(b64_raw[i : i + 76] for i in range(0, len(b64_raw), 76))
            tmp_b64 = "/data/local/tmp/hdk_pkg.b64"
            tmp_hap = "/data/local/tmp/hdk_pkg.hap"
            upload_cmd = (
                f"rm -f {tmp_b64} {tmp_hap}\n"
                f"cat << '__HDK_B64_EOF__' > {tmp_b64}\n"
                f"{wrapped}\n"
                f"__HDK_B64_EOF__\n"
                f"base64 -d {tmp_b64} > {tmp_hap} && rm -f {tmp_b64} "
                f"&& bm install -p {tmp_hap} -r && rm -f {tmp_hap}"
            )
            _, out = self.shell(upload_cmd, timeout=90)
            return ("install bundle successfully" in out), out

        if self.ssh_host:
            rname = remote_name or local_hap.name
            rpath = f"{self.staging_dir}/{rname}"
            self._run_host(f"mkdir -p {shlex.quote(self.staging_dir)}", timeout=15)
            scp = subprocess.run(
                [
                    "scp", "-q",
                    "-o", "ControlMaster=auto",
                    "-o", "ControlPath=/tmp/hdk-ssh-%r@%h-%p",
                    "-o", "ControlPersist=600",
                    str(local_hap),
                    f"{self.ssh_host}:{rpath}",
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=180,
            )
            if scp.returncode != 0:
                return False, f"scp failed: {scp.stderr}"
            hap_arg = rpath
        else:
            hap_arg = str(local_hap)

        last_out = ""
        for attempt in range(2):
            _, out = self.hdc("install", "-r", hap_arg, timeout=180)
            last_out = out
            if "install bundle successfully" in out:
                return True, out
            if attempt == 0:
                time.sleep(2.0)
        return False, last_out

    def force_stop(self, bundle_name: str) -> None:
        self.shell(f"aa force-stop {shlex.quote(bundle_name)}", timeout=15)

    def clean_app_and_faultlogs(
        self,
        bundle_name: str,
        *,
        clear_hilog: bool = False,
        skip_data_clean: bool = False,
        mark_start: bool = True,
    ) -> None:
        """Stop app, remove target-scoped faultlogs (exact bundle boundary delimiters), and mark run start.

        Automatically invokes `mark_run_start(bundle_name)` when `mark_start=True` so stale
        faultlogs or hilogs from prior runs can never be misattributed to the new trial.
        """
        if not bundle_name or not bundle_name.strip():
            raise ValueError("bundle_name must be non-empty before cleaning app state or faultlogs")
        b = shlex.quote(bundle_name)
        clean_data = "" if skip_data_clean else f"bm clean -n {b} -d 2>/dev/null || true; "
        hilog_part = "hilog -r 2>/dev/null || true; " if clear_hilog else ""
        self.shell(
            f"aa force-stop {b}; "
            f"for f in /data/log/faultlog/faultlogger/*; do "
            f"[ -f \"$f\" ] || continue; bn=$(basename \"$f\"); "
            f"case \"$bn\" in *-{bundle_name}-*|*_{bundle_name}_*|*-{bundle_name}|*-{bundle_name}.log|*-{bundle_name}.txt) rm -f \"$f\" 2>/dev/null || true ;; esac; "
            f"done; "
            f"{clean_data}{hilog_part}true",
            timeout=25,
        )
        if mark_start:
            self.mark_run_start(bundle_name)

    def mark_run_start(self, bundle_name: str = "") -> str:
        """Record a run-start millisecond timestamp and marker file to ignore stale crashes/hilogs."""
        self._run_marker = f"HDK_RUN_START_{uuid.uuid4().hex[:10]}"
        _, ts_out = self.shell(
            f"date '+%m-%d %H:%M:%S.%3N' 2>/dev/null || date '+%m-%d %H:%M:%S.000'; "
            f"touch /data/local/tmp/.hdk_mark_{self._run_marker}",
            timeout=10,
        )
        lines = [ln.strip() for ln in ts_out.splitlines() if ln.strip()]
        ts = lines[0] if lines else ""
        if "%3N" in ts or "3N" in ts:
            ts = ts.split(".")[0] + ".999"
        self._run_start_ts = ts
        return self._run_marker

    def start_ability(self, bundle_name: str, ability_name: str) -> tuple[bool, str]:
        last_out = ""
        for attempt in range(3):
            rc, out = self.shell(
                f"aa start -b {shlex.quote(bundle_name)} -a {shlex.quote(ability_name)}",
                timeout=45,
            )
            last_out = out
            if rc == 0 and "start ability successfully" in out:
                return True, out
            if ("10106102" in out or "screen" in out.lower()) and attempt < 2:
                self.wake_and_unlock()
                continue
            if ("TIMEOUT" in out or "failed to start" in out.lower() or rc == 124) and attempt < 2:
                time.sleep(2.0)
                continue
            return False, out
        return False, f"start_ability failed: {last_out}"

    def wait_for_app_ready(self, bundle_name: str, timeout_s: float = 15.0) -> bool:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            rc, out = self.shell(f"pidof {shlex.quote(bundle_name)}", timeout=8)
            if rc == 0 and out.strip():
                return True
            time.sleep(0.5)
        return False

    # ---- ArkUI Input Primitives ----

    def dump_layout(self) -> Optional[dict]:
        tmp = "/data/local/tmp/hdk_layout.json"
        rc, out = self.shell(
            f"rm -f {tmp}; uitest dumpLayout -p {tmp} >/dev/null 2>&1 && [ -s {tmp} ] && cat {tmp} && echo ''",
            timeout=20,
        )
        if rc != 0:
            return None
        idx = out.find("{")
        jend = out.rfind("}")
        if idx == -1 or jend <= idx:
            return None
        try:
            return json.loads(out[idx : jend + 1])
        except json.JSONDecodeError:
            return None

    def click(self, x: int, y: int) -> None:
        self.shell(f"uitest uiInput click {x} {y}", timeout=10)

    def long_click(self, x: int, y: int) -> None:
        self.shell(f"uitest uiInput longClick {x} {y}", timeout=10)

    def swipe(self, x1: int, y1: int, x2: int, y2: int, velocity: int = 800) -> None:
        self.shell(f"uitest uiInput swipe {x1} {y1} {x2} {y2} {velocity}", timeout=12)

    def key_back(self) -> None:
        self.shell("uitest uiInput keyEvent Back", timeout=10)

    def input_text(
        self,
        x: int,
        y: int,
        text: str,
        clear: bool = True,
        fast_uitest_input: bool = False,
    ) -> None:
        """Deliver exact ASCII/UTF-8 text into a focused ArkUI TextInput.

        By default uses the Huawei Chinese Pinyin IME-safe sequence:
        focus -> optional Ctrl+A/Del -> split numeric/alpha/mixed-case chunks with
        Enter commits (keyEvent 2054) -> dismiss soft keyboard.
        Set `fast_uitest_input=True` to use single-command `uitest uiInput inputText`.
        """
        if fast_uitest_input:
            parts_fast = []
            if clear:
                parts_fast.extend([
                    f"uitest uiInput click {x} {y}",
                    "uitest uiInput keyEvent 2072 2017",
                    "uitest uiInput keyEvent 2055",
                ])
            parts_fast.append(f"uitest uiInput inputText {x} {y} {shlex.quote(text)}")
            parts_fast.append("aa force-stop com.huawei.hmos.inputmethod 2>/dev/null || true")
            self.shell("; ".join(parts_fast), timeout=30)
            return

        parts = [f"uitest uiInput click {x} {y}"]
        if clear:
            parts.extend([
                "uitest uiInput keyEvent 2072 2017",
                "uitest uiInput keyEvent 2055",
            ])
        chunks: list[str] = []
        for seg in re.findall(r"[0-9]+|[A-Za-z]+|[^0-9A-Za-z]+", text) or [text]:
            if any("a" <= c <= "z" for c in seg) and any("A" <= c <= "Z" for c in seg):
                for ch in re.findall(r"[A-Z][a-z]+|[A-Z]+|[a-z]+", seg):
                    if ch.isupper() and 1 < len(ch) <= 4:
                        chunks.extend(list(ch))
                    else:
                        chunks.append(ch)
            else:
                chunks.append(seg)
        for chunk in chunks:
            parts.append(f"uitest uiInput text {shlex.quote(chunk)}")
            parts.append("uitest uiInput keyEvent 2054")
        parts.append("aa force-stop com.huawei.hmos.inputmethod 2>/dev/null || true")
        self.shell("; ".join(parts), timeout=max(15, 10 + len(chunks)))

    # ---- Crash, Layout, Hilog & Runtime Introspection ----

    def poll_crash_and_layout(self, bundle_name: str) -> tuple[bool, str, Optional[dict]]:
        """Single batched shell call: check process alive + run-scoped crash log + dumpLayout."""
        tmp = "/data/local/tmp/hdk_layout.json"
        b = shlex.quote(bundle_name)
        mark_file = f"/data/local/tmp/.hdk_mark_{self._run_marker}" if self._run_marker else ""
        newer_check = f"[ \"$f\" -nt {shlex.quote(mark_file)} ] || continue; " if mark_file else ""
        start_ts = self._run_start_ts
        cmd = (
            f"PID=$(pidof {b}); echo \"__HDK_PID__=$PID\"; "
            f"if [ -z \"$PID\" ]; then "
            f"echo '__HDK_CRASH_BEGIN__'; "
            f"hilog -x | grep -F {shlex.quote(bundle_name + '/AppKit')} ; "
            f"hilog -x | grep -F {shlex.quote(bundle_name + '/ArkCompiler')} ; "
            f"echo '__HDK_FAULTLOG_BEGIN__'; "
            f"for f in /data/log/faultlog/faultlogger/*; do "
            f"[ -f \"$f\" ] || continue; {newer_check}"
            f"bn=$(basename \"$f\"); "
            f"case \"$bn\" in *-{bundle_name}-*|*_{bundle_name}_*|*-{bundle_name}|*-{bundle_name}.log|*-{bundle_name}.txt) head -n 60 \"$f\" 2>/dev/null || true ;; esac; "
            f"done; "
            f"echo '__HDK_CRASH_END__'; "
            f"else "
            f"rm -f {tmp}; uitest dumpLayout -p {tmp} >/dev/null 2>&1 "
            f"&& [ -s {tmp} ] && echo '__HDK_LAYOUT_BEGIN__' && cat {tmp} && echo ''; "
            f"fi"
        )
        rc, out = self.shell(cmd, timeout=25)
        if rc != 0:
            return True, "", None
        if "__HDK_CRASH_BEGIN__" in out:
            seg = out.split("__HDK_CRASH_BEGIN__", 1)[1].split("__HDK_CRASH_END__", 1)[0]
            hilog_part, _, fault_part = seg.partition("__HDK_FAULTLOG_BEGIN__")
            crash_text = filter_hilog_crash_lines(hilog_part, bundle_name=bundle_name, start_ts=start_ts)
            if not crash_text and fault_part.strip():
                crash_text = fault_part.strip()
            return False, crash_text, None

        if "__HDK_LAYOUT_BEGIN__" in out:
            seg = out.split("__HDK_LAYOUT_BEGIN__", 1)[1]
            jidx = seg.find("{")
            jend = seg.rfind("}")
            if jidx != -1 and jend > jidx:
                try:
                    return True, "", json.loads(seg[jidx : jend + 1])
                except json.JSONDecodeError:
                    return True, "", None
        return True, "", None

    @staticmethod
    def _matches_bundle_faultlog(filename: str, bundle_name: str) -> bool:
        """Return True iff `filename` belongs to `bundle_name` with exact boundary delimiters."""
        if not bundle_name:
            return True
        return (
            f"-{bundle_name}-" in filename
            or f"_{bundle_name}_" in filename
            or filename.endswith(f"-{bundle_name}")
            or filename.endswith(f"-{bundle_name}.log")
            or filename.endswith(f"-{bundle_name}.txt")
        )

    def list_faultlogs(self, bundle_name: str = "", only_since_run_start: bool = True) -> list[str]:
        """List faultlogger files matching `bundle_name` (exact boundary + optional run-start freshness)."""
        mark_file = f"/data/local/tmp/.hdk_mark_{self._run_marker}" if (only_since_run_start and self._run_marker) else ""
        if mark_file:
            cmd = (
                f"for f in /data/log/faultlog/faultlogger/*; do "
                f"[ -f \"$f\" ] || continue; [ \"$f\" -nt {shlex.quote(mark_file)} ] || continue; "
                f"basename \"$f\"; done 2>/dev/null || true"
            )
        else:
            cmd = "ls -1 /data/log/faultlog/faultlogger/ 2>/dev/null || true"
        rc, out = self.shell(cmd, timeout=15)
        if rc != 0 or not out:
            return []
        files = [line.strip() for line in out.splitlines() if line.strip()]
        if bundle_name:
            files = [f for f in files if self._matches_bundle_faultlog(f, bundle_name)]
        return sorted(files)

    def read_faultlog(self, filename: str) -> str:
        path = f"/data/log/faultlog/faultlogger/{filename}"
        _, out = self.shell(f"cat {shlex.quote(path)} 2>/dev/null || true", timeout=20)
        return out

    def read_appkit_crash_hilog(self, bundle_name: str) -> str:
        """Read AppKit / ArkCompiler JsError stack trace from hilog for `bundle_name`."""
        _, out = self.shell(
            f"hilog -x | grep -F {shlex.quote(bundle_name + '/AppKit')} ; "
            f"hilog -x | grep -F {shlex.quote(bundle_name + '/ArkCompiler')}",
            timeout=20,
        )
        return filter_hilog_crash_lines(out, bundle_name=bundle_name, start_ts=self._run_start_ts)

    def read_hilog_matching(
        self,
        pattern: str,
        max_lines: int = 0,
        since_run_start: bool = True,
    ) -> tuple[bool, list[str]]:
        """Read hilog lines matching a literal `pattern`, optionally filtered by run-start timestamp."""
        rc, out = self.shell(
            f"hilog -x > /data/local/tmp/_hdk_hilog.tmp "
            f"&& (grep -F {shlex.quote(pattern)} /data/local/tmp/_hdk_hilog.tmp || true) "
            f"&& echo __HDK_HILOG_OK__",
            timeout=15,
        )
        ok = rc == 0 and "__HDK_HILOG_OK__" in out
        start_ts = self._run_start_ts if since_run_start else ""
        lines: list[str] = []
        for ln in out.splitlines():
            if pattern not in ln:
                continue
            if start_ts:
                parts = ln.split(None, 2)
                if len(parts) >= 2 and f"{parts[0]} {parts[1]}" < start_ts:
                    continue
            lines.append(ln)
        if max_lines > 0:
            lines = lines[-max_lines:]
        return ok, lines

    def probe_tracing_capabilities(self) -> dict[str, bool]:
        """Probe kernel eBPF/uprobe capabilities on the target HarmonyOS device."""
        caps = self.capabilities(refresh=True)
        return {"uprobes": caps.has_uprobes}

    def get_bundle_uid(self, bundle_name: str) -> Optional[int]:
        """Query HarmonyOS bundle UID via `bm dump -n <bundle>`."""
        _, out = self.shell(f"bm dump -n {shlex.quote(bundle_name)} 2>/dev/null | grep -m1 '\"uid\"'", timeout=15)
        m = re.search(r'"uid"\s*:\s*(\d+)', out)
        return int(m.group(1)) if m else None

    def dump_common_events(self, bundle_name: str) -> list[str]:
        """Discover dynamically subscribed CommonEvents for `bundle_name` via `cem dump`."""
        _, out = self.shell(f"cem dump -a 2>/dev/null | grep -A 8 {shlex.quote(bundle_name)} || true", timeout=15)
        events: list[str] = []
        for m in re.finditer(r"Events:\s*([^\n]+)", out):
            for tok in m.group(1).replace(",", " ").split():
                tok = tok.strip()
                if tok and tok not in events:
                    events.append(tok)
        return events
