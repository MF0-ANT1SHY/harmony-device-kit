from __future__ import annotations

import json
import queue
import re
import shlex
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, Iterable, Sequence, TypeVar

from harmony_device_kit.contracts.capability import (
    BundleModuleInfo,
    BundleRuntimeInfo,
    CapabilityName,
    CapabilityProviderContract,
    CapabilityTimeouts,
    CrashCursorSnapshot,
    ForegroundState,
    HostLoadReading,
    InputAction,
    InputKind,
    InputReceipt,
    InstallOutcome,
    IntentCommandSpec,
    IntentDispatchResult,
    LaunchOutcome,
    NativeCrashArchiveRow,
    ProcessCounters,
    ProcessStatus,
    RunBaseline,
    SessionState,
    SlotConcurrency,
    StepObservation,
    TargetCapabilities,
    TestDeviceContract,
    UtilityResult,
    require_session_state,
)
from harmony_device_kit.contracts.device import (
    DeviceCapabilities,
    DeviceFeature,
    DeviceKind,
    DeviceProvider,
    DeviceState,
    ManagedDevice,
    ShellResult,
    require_non_empty,
    require_positive_timeout,
)
from harmony_device_kit.contracts.errors import (
    ConnectionFailedError,
    ContractError,
    InvalidStateError,
    OperationFailedError,
    OperationTimeoutError,
    PreconditionError,
    UnsupportedCapabilityError,
)
from harmony_device_kit.faultlog import (
    CrashInfo,
    FAULTLOG_TEMP_DIR,
    bundle_matches_module,
    is_hilog_block_closed,
    matches_bundle_faultlog,
    parse_appkit_hilog_crashes,
    parse_faultlog,
    verify_fault_evidence,
)
from harmony_device_kit.layout import (
    SYSTEM_DISMISS_LABELS,
    find_system_dismiss_center,
    layout_contains_bundle,
)

T = TypeVar("T")
R = TypeVar("R")

_HILOG_TS_RE = re.compile(r"^(\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+")
_ACT_RC_RE = re.compile(r"__HDK_ACT_RC__=(\d+)")
_LAYOUT_BEGIN = "__HDK_LAYOUT_BEGIN__"
_LAYOUT_END = "__HDK_LAYOUT_END__"

_FEATURE_TO_CAPS: dict[DeviceFeature, tuple[CapabilityName, ...]] = {
    DeviceFeature.SHELL: (
        CapabilityName.LAYOUT,
        CapabilityName.INPUT_UI,
        CapabilityName.INTENT_DISPATCH,
        CapabilityName.COMMON_EVENT_DISCOVERY,
        CapabilityName.APP_LIFECYCLE,
        CapabilityName.BUNDLE_QUERY,
        CapabilityName.TARGET_UTILITY,
    ),
    DeviceFeature.UINPUT: (CapabilityName.INPUT_RAW_EVENTS,),
    DeviceFeature.FAULTLOGGER_DIR: (
        CapabilityName.CRASH_COLLECTION,
        CapabilityName.NATIVE_CRASH_ARCHIVE,
        CapabilityName.FAULTLOG_PUBLICATION,
    ),
    DeviceFeature.FAULTLOG_TEMP_DIR: (CapabilityName.CRASH_COLLECTION,),
    DeviceFeature.HILOG: (
        CapabilityName.HILOG,
        CapabilityName.CRASH_COLLECTION,
        CapabilityName.FAULTLOG_PUBLICATION,
    ),
    DeviceFeature.PROC_COUNTERS: (CapabilityName.PROC_COUNTERS,),
    DeviceFeature.HW_PMU: (CapabilityName.HW_PMU,),
    DeviceFeature.SCREENSHOT: (CapabilityName.SCREENSHOT,),
    DeviceFeature.HOST_SCREENSHOT: (CapabilityName.SCREENSHOT,),
    DeviceFeature.FILE_TRANSFER: (CapabilityName.FILE_TRANSFER,),
    DeviceFeature.REVERSE_PORT: (CapabilityName.REVERSE_PORT,),
    DeviceFeature.INSTALL_PACKAGE: (CapabilityName.PACKAGE_INSTALL,),
    DeviceFeature.KERNEL_UPROBES: (CapabilityName.KERNEL_UPROBES,),
}

_KEY_ALIASES: dict[str, str] = {
    "home": "Home",
    "back": "Back",
    "power": "Power",
    "enter": "2054",
    "del": "2055",
    "delete": "2055",
    "backspace": "2055",
    "tab": "2049",
    "esc": "2070",
    "escape": "2070",
    "space": "2050",
    "up": "2012",
    "down": "2013",
    "left": "2014",
    "right": "2015",
}


def _map_capabilities(dev_caps: DeviceCapabilities) -> TargetCapabilities:
    caps: set[CapabilityName] = set()
    for feat in dev_caps.features:
        caps.update(_FEATURE_TO_CAPS.get(feat, ()))
    return TargetCapabilities(
        device_kind=dev_caps.device_kind,
        capabilities=frozenset(caps),
        screen_size=dev_caps.screen_size,
    )


def _parse_stat_metrics(stat_line: str) -> tuple[int, int] | None:
    rparen = stat_line.rfind(")")
    if rparen < 0:
        return None
    fields = stat_line[rparen + 2 :].split()
    if len(fields) <= 19:
        return None
    try:
        utime = int(fields[11])
        stime = int(fields[12])
        start_tick = int(fields[19])
    except ValueError:
        return None
    cpu_ns = (utime + stime) * 10_000_000
    return start_tick, cpu_ns


def _parse_pss_from_smaps(text: str) -> int | None:
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Pss:"):
            parts = s.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1]) * 1024
    return None


def _parse_pss_from_hidumper_mem(text: str) -> int | None:
    for line in text.splitlines():
        m = re.match(r"^\s*Total\s+(\d+)\b", line)
        if m:
            return int(m.group(1)) * 1024
        low = line.strip().lower()
        m2 = re.search(r"pss\s*(?:total)?\s*[:=]\s*(\d+)", low)
        if m2:
            return int(m2.group(1)) * 1024
    return None


def _extract_json_object(text: str) -> dict | None:
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end < start:
        return None
    try:
        obj = json.loads(text[start : end + 1])
    except json.JSONDecodeError:
        return None
    return obj if isinstance(obj, dict) else None


def _parse_hilog_dt(line: str, ref: datetime) -> datetime | None:
    m = _HILOG_TS_RE.match(line)
    if not m:
        return None
    try:
        parsed = datetime.strptime(f"{ref.year}-{m.group(1)}", "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    if parsed.month == 12 and ref.month == 1:
        parsed = parsed.replace(year=ref.year - 1)
    elif parsed.month == 1 and ref.month == 12:
        parsed = parsed.replace(year=ref.year + 1)
    if ref.tzinfo is not None:
        parsed = parsed.replace(tzinfo=ref.tzinfo)
    return parsed


def _build_raw_event_command(events: tuple[dict, ...]) -> str:
    cmds: list[str] = []
    for ev in events:
        if not isinstance(ev, dict):
            raise PreconditionError("perform_input", "raw event entry must be a dict")
        kind = str(ev.get("kind") or ev.get("op") or "").strip().lower()
        if kind in ("touch_down", "down", "d"):
            cmds.append(f"uinput -T -d {int(ev['x'])} {int(ev['y'])}")
        elif kind in ("touch_move", "move", "m"):
            cmds.append(f"uinput -T -m {int(ev['x'])} {int(ev['y'])}")
        elif kind in ("touch_up", "up", "u"):
            cmds.append(f"uinput -T -u {int(ev['x'])} {int(ev['y'])}")
        elif kind in ("touch_click", "click", "tap"):
            cmds.append(f"uinput -T -c {int(ev['x'])} {int(ev['y'])}")
        elif kind in ("key", "key_down", "key_up"):
            code = int(ev.get("code", ev.get("key", 0)))
            flag = "-d" if kind == "key_down" else ("-u" if kind == "key_up" else "-c")
            cmds.append(f"uinput -K {flag} {code}")
        elif kind in ("sleep", "delay", "wait"):
            ms = max(0, int(ev.get("ms", ev.get("duration_ms", 0))))
            if ms > 0:
                cmds.append(f"sleep {ms / 1000.0:.3f}")
        elif "cmd" in ev:
            raw_cmd = str(ev["cmd"]).strip()
            if not raw_cmd.startswith("uinput "):
                raise PreconditionError("perform_input", f"unsupported raw command: {raw_cmd!r}")
            cmds.append(raw_cmd)
        else:
            raise PreconditionError("perform_input", f"unsupported raw event: {ev!r}")
    if not cmds:
        raise PreconditionError("perform_input", "raw_events must not be empty")
    return " && ".join(cmds)


def _chunk_text(text: str, size: int = 40) -> list[str]:
    if not text:
        return []
    return [text[i : i + size] for i in range(0, len(text), size)]


def _build_ui_input_command(action: InputAction) -> str:
    k = action.kind
    if k == InputKind.CLICK:
        return f"uitest uiInput click {int(action.x)} {int(action.y)}"
    if k == InputKind.LONG_CLICK:
        return f"uitest uiInput longClick {int(action.x)} {int(action.y)}"
    if k == InputKind.SWIPE:
        vel = max(1, int(action.velocity))
        return (
            f"uitest uiInput swipe {int(action.x)} {int(action.y)} "
            f"{int(action.x2)} {int(action.y2)} {vel}"
        )
    if k == InputKind.BACK:
        return "uitest uiInput keyEvent Back"
    if k == InputKind.KEY:
        key_val = require_non_empty(action.key, "key", "perform_input")
        tokens = [
            shlex.quote(_KEY_ALIASES.get(tok.lower(), tok))
            for tok in key_val.strip().split()
        ]
        return "uitest uiInput keyEvent " + " ".join(tokens)
    if k in (InputKind.TEXT, InputKind.CLEAR_AND_TEXT):
        parts: list[str] = []
        tx = int(action.x)
        ty = int(action.y)
        if k == InputKind.CLEAR_AND_TEXT or action.clear:
            if tx > 0 or ty > 0:
                parts.append(f"uitest uiInput click {tx} {ty}")
            parts.append("uitest uiInput keyEvent Combine 2072 2000")
            parts.append("uitest uiInput keyEvent 2055")
        if action.text:
            for chunk in _chunk_text(action.text):
                parts.append(f"uitest uiInput inputText {tx} {ty} {shlex.quote(chunk)}")
        if not parts:
            parts.append(f"uitest uiInput click {tx} {ty}")
        return " && ".join(parts)
    if k == InputKind.RAW_EVENTS:
        return _build_raw_event_command(action.raw_events)
    raise PreconditionError("perform_input", f"unsupported input kind: {k!r}")


def _output_has_error(output: str) -> bool:
    low = output.lower()
    return (
        "error:" in low
        or "execute failed" in low
        or "unknown option" in low
        or "not found" in low
    )


def _match_cmdline_bundle(cmdline: str, bundle_name: str) -> bool:
    token = cmdline.strip().split(" ", 1)[0].strip()
    if not token:
        return False
    return token == bundle_name or token.startswith(f"{bundle_name}:")


class HarmonyKitDevice:
    def __init__(
        self,
        device: ManagedDevice,
        *,
        timeouts: CapabilityTimeouts | None = None,
        releaser: Callable[[ManagedDevice], None] | None = None,
    ) -> None:
        self._device = device
        self._timeouts = timeouts or CapabilityTimeouts()
        self._releaser = releaser
        self._state = SessionState.READY if device.state == DeviceState.READY else (
            SessionState.RELEASED if device.state == DeviceState.RELEASED else SessionState.FAILED
        )
        self._target_caps: TargetCapabilities | None = None
        self._known_foreign_temp: set[str] = set()
        self._hilog_cache: dict[str, str] = {}

    @property
    def handle_id(self) -> str:
        return self._device.handle_id

    @property
    def state(self) -> SessionState:
        dev_state = self._device.state
        if dev_state == DeviceState.RELEASED:
            return SessionState.RELEASED
        if dev_state == DeviceState.FAILED:
            return SessionState.FAILED
        return self._state

    def _require_ready(self, operation: str) -> None:
        require_session_state(self.state, (SessionState.READY,), operation)

    def _require_cap(self, cap: CapabilityName, operation: str) -> TargetCapabilities:
        self._require_ready(operation)
        caps = self.capabilities()
        caps.require(cap, operation)
        return caps

    def capabilities(self, refresh: bool = False) -> TargetCapabilities:
        if self._target_caps is None or refresh:
            dev_caps = self._device.capabilities(refresh=refresh)
            self._target_caps = _map_capabilities(dev_caps)
        return self._target_caps

    def supports(self, cap: CapabilityName | str) -> bool:
        return self.capabilities().supports(cap)

    def _shell(
        self,
        command: str,
        *,
        operation: str,
        timeout_s: float | None = None,
    ) -> ShellResult:
        self._require_ready(operation)
        eff_timeout = self._timeouts.utility_s if timeout_s is None else timeout_s
        try:
            return self._device.exec_shell(command, timeout_s=eff_timeout)
        except ConnectionFailedError:
            self._state = SessionState.FAILED
            raise

    def is_ready(self) -> bool:
        if self.state != SessionState.READY:
            return False
        try:
            res = self._device.exec_shell("echo __HDK_READY__", timeout_s=5.0)
        except (ConnectionFailedError, OperationTimeoutError):
            return False
        return res.exit_code == 0 and "__HDK_READY__" in res.output

    def ability_service_ready(self) -> bool:
        self._require_cap(CapabilityName.APP_LIFECYCLE, "ability_service_ready")
        res = self._shell(
            "bm dump -a 2>&1",
            operation="ability_service_ready",
            timeout_s=self._timeouts.ready_s,
        )
        if res.exit_code != 0 or _output_has_error(res.output):
            return False
        return any("." in line for line in res.output.splitlines() if line.strip())

    def wake_and_unlock(self) -> None:
        self._require_ready("wake_and_unlock")
        try:
            self._device.wake_and_unlock(timeout_s=self._timeouts.ready_s)
        except ConnectionFailedError:
            self._state = SessionState.FAILED
            raise

    def device_clock(self) -> datetime:
        self._require_cap(CapabilityName.APP_LIFECYCLE, "device_clock")
        res = self._shell(
            "date '+%Y-%m-%d %H:%M:%S %z'",
            operation="device_clock",
            timeout_s=10.0,
        )
        if res.exit_code != 0:
            raise OperationFailedError(
                "device_clock",
                "failed to query device clock",
                exit_code=res.exit_code,
                output=res.output,
            )
        for line in res.output.splitlines():
            s = line.strip()
            for fmt in (
                "%Y-%m-%d %H:%M:%S %z",
                "%Y-%m-%d %H:%M:%S.%f %z",
                "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%d %H:%M:%S.%f",
            ):
                try:
                    dt = datetime.strptime(s, fmt)
                    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
                except ValueError:
                    continue
        raise OperationFailedError("device_clock", f"unparseable date output: {res.output!r}", output=res.output)

    def install_package(self, hap_path: Path, *, timeout_s: float = 300.0) -> InstallOutcome:
        self._require_cap(CapabilityName.PACKAGE_INSTALL, "install_package")
        require_positive_timeout(timeout_s, "install_package")
        path = Path(hap_path)
        if not (path.is_file() or path.is_dir()):
            raise PreconditionError("install_package", f"expected a package file or directory: {path}")
        try:
            res = self._device.install_package(path, timeout_s=timeout_s)
        except ConnectionFailedError:
            self._state = SessionState.FAILED
            raise
        return InstallOutcome(installed=res.installed, output=res.output)

    def uninstall_package(self, bundle_name: str) -> None:
        self._require_cap(CapabilityName.PACKAGE_INSTALL, "uninstall_package")
        require_non_empty(bundle_name, "bundle_name", "uninstall_package")
        res = self._shell(
            f"bm uninstall -n {shlex.quote(bundle_name)}",
            operation="uninstall_package",
            timeout_s=self._timeouts.install_s,
        )
        if res.exit_code != 0 or _output_has_error(res.output) or "failed" in res.output.lower():
            raise OperationFailedError(
                "uninstall_package",
                f"failed to uninstall {bundle_name}",
                exit_code=res.exit_code,
                output=res.output,
            )

    def query_bundle_info(self, bundle_name: str, *, include_hashes: bool = False) -> BundleRuntimeInfo | None:
        self._require_cap(CapabilityName.BUNDLE_QUERY, "query_bundle_info")
        require_non_empty(bundle_name, "bundle_name", "query_bundle_info")
        res = self._shell(
            f"bm dump -n {shlex.quote(bundle_name)} 2>&1",
            operation="query_bundle_info",
            timeout_s=self._timeouts.utility_s,
        )
        low = res.output.lower()
        if "failed to get" in low or "error:" in low or res.exit_code != 0 and "{" not in res.output:
            return None
        data = _extract_json_object(res.output)
        if data is None:
            return None

        app_info = data.get("applicationInfo") or {}
        raw_uid = app_info.get("uid", data.get("uid"))
        uid: int | None = None
        if isinstance(raw_uid, int) and not isinstance(raw_uid, bool):
            uid = raw_uid
        elif isinstance(raw_uid, str) and raw_uid.isdigit():
            uid = int(raw_uid)

        entry_module = str(data.get("mainEntry") or app_info.get("entryModuleName") or "")
        raw_modules = data.get("hapModuleInfos") or data.get("hapModuleInfo") or []
        if isinstance(raw_modules, dict):
            raw_modules = [raw_modules]

        module_rows: list[tuple[str, str, tuple[str, ...]]] = []
        seen_abilities: list[str] = []
        seen_ab_set: set[str] = set()

        def _add_ability(name: str) -> None:
            if name and name not in seen_ab_set:
                seen_ab_set.add(name)
                seen_abilities.append(name)

        for hm in raw_modules:
            if not isinstance(hm, dict):
                continue
            mod_name = str(hm.get("moduleName") or hm.get("name") or "")
            hap_path = str(hm.get("hapPath") or "")
            is_entry = hm.get("moduleType") in (1, "entry") or mod_name == entry_module or mod_name == "entry"
            if not entry_module and is_entry:
                entry_module = mod_name
            ab_names: list[str] = []
            main_ab = str(hm.get("mainAbility") or hm.get("mainElementName") or "")
            if main_ab:
                ab_names.append(main_ab)
                if is_entry and main_ab in seen_ab_set:
                    seen_abilities.remove(main_ab)
                    seen_abilities.insert(0, main_ab)
                elif is_entry:
                    seen_ab_set.add(main_ab)
                    seen_abilities.insert(0, main_ab)
                else:
                    _add_ability(main_ab)
            raw_abs = hm.get("abilityInfos") or hm.get("abilityInfo") or []
            if isinstance(raw_abs, dict):
                raw_abs = [raw_abs]
            for ab in raw_abs:
                if isinstance(ab, dict):
                    nm = str(ab.get("name") or "")
                    if nm:
                        if nm not in ab_names:
                            ab_names.append(nm)
                        _add_ability(nm)
            module_rows.append((mod_name, hap_path, tuple(ab_names)))

        top_abs = data.get("abilityInfos") or []
        if isinstance(top_abs, list):
            for ab in top_abs:
                if isinstance(ab, dict):
                    _add_ability(str(ab.get("name") or ""))

        hashes_by_path: dict[str, str] = {}
        if include_hashes:
            paths = [hp for _, hp, _ in module_rows if hp]
            if paths:
                qpaths = " ".join(shlex.quote(p) for p in paths)
                hres = self._shell(
                    f"sha256sum {qpaths} 2>/dev/null || true",
                    operation="query_bundle_info",
                    timeout_s=self._timeouts.utility_s,
                )
                for ln in hres.output.splitlines():
                    parts = ln.strip().split(None, 1)
                    if len(parts) == 2 and len(parts[0]) == 64:
                        hashes_by_path[parts[1].strip()] = parts[0]

        modules = tuple(
            BundleModuleInfo(
                module_name=mod_name,
                hap_path=hap_path,
                sha256=hashes_by_path.get(hap_path, ""),
                abilities=abilities,
            )
            for mod_name, hap_path, abilities in module_rows
        )
        raw_vc = data.get("versionCode", app_info.get("versionCode"))
        version_code = raw_vc if type(raw_vc) is int and raw_vc >= 0 else None
        raw_vn = data.get("versionName", app_info.get("versionName", ""))
        version_name = raw_vn.strip() if isinstance(raw_vn, str) else ""
        return BundleRuntimeInfo(
            bundle_name=bundle_name,
            entry_module=entry_module,
            uid=uid,
            abilities=tuple(seen_abilities),
            modules=modules,
            version_code=version_code,
            version_name=version_name,
        )

    def is_installed(self, bundle_name: str) -> bool:
        self._require_cap(CapabilityName.BUNDLE_QUERY, "is_installed")
        require_non_empty(bundle_name, "bundle_name", "is_installed")
        return self.query_bundle_info(bundle_name) is not None

    def clean_app_state(
        self,
        bundle_name: str,
        *,
        clear_data: bool = True,
        clear_faultlogs: bool = True,
        clear_hilog: bool = False,
        mark_start: bool = True,
    ) -> RunBaseline:
        self._require_cap(CapabilityName.APP_LIFECYCLE, "clean_app_state")
        require_non_empty(bundle_name, "bundle_name", "clean_app_state")
        if clear_hilog:
            self._require_cap(CapabilityName.HILOG, "clean_app_state")

        qbundle = shlex.quote(bundle_name)
        self._shell(f"aa force-stop {qbundle}", operation="clean_app_state", timeout_s=self._timeouts.clean_s)

        if clear_data:
            res = self._shell(
                f"bm clean -n {qbundle} -c && bm clean -n {qbundle} -d",
                operation="clean_app_state",
                timeout_s=self._timeouts.clean_s,
            )
            if res.exit_code != 0 and "failed to clean" in res.output.lower():
                raise OperationFailedError(
                    "clean_app_state",
                    f"failed to clear data for {bundle_name}",
                    exit_code=res.exit_code,
                    output=res.output,
                )

        if clear_faultlogs:
            fault_dirs = self._device.capabilities().faultlog_dirs
            rm_parts: list[str] = []
            for fdir in fault_dirs:
                qd = shlex.quote(fdir)
                rm_parts.append(f"rm -f {qd}/*-{qbundle}-* {qd}/*_{qbundle}_* 2>/dev/null || true")
            if rm_parts:
                self._shell("; ".join(rm_parts), operation="clean_app_state", timeout_s=self._timeouts.clean_s)

        if clear_hilog:
            hres = self._shell("hilog -r", operation="clean_app_state", timeout_s=self._timeouts.clean_s)
            if hres.exit_code != 0:
                raise OperationFailedError(
                    "clean_app_state",
                    "failed to clear hilog",
                    exit_code=hres.exit_code,
                    output=hres.output,
                )

        clk = self.device_clock()
        start_ts = clk.strftime("%Y-%m-%d %H:%M:%S")
        marker_id = uuid.uuid4().hex[:12]

        baseline_crashes: frozenset[str] = frozenset()
        crash_source: str | None = None
        self._known_foreign_temp.clear()
        self._hilog_cache.clear()
        if self.supports(CapabilityName.CRASH_COLLECTION):
            snap = self.list_crashes(bundle_name, baseline=None, include_pending=True)
            baseline_crashes = frozenset(snap.records) | snap.foreign_records
            crash_source = snap.source

        return RunBaseline(
            bundle_name=bundle_name,
            marker_id=marker_id,
            start_ts=start_ts,
            device_clock=clk,
            baseline_crashes=baseline_crashes,
            crash_source=crash_source,
        )

    def start_ability(
        self,
        bundle_name: str,
        ability_name: str,
        *,
        module_name: str | None = None,
        wait_ready_s: float = 0.0,
    ) -> LaunchOutcome:
        self._require_cap(CapabilityName.APP_LIFECYCLE, "start_ability")
        require_non_empty(bundle_name, "bundle_name", "start_ability")
        require_non_empty(ability_name, "ability_name", "start_ability")

        cmd = f"aa start -b {shlex.quote(bundle_name)} -a {shlex.quote(ability_name)}"
        if module_name:
            cmd += f" -m {shlex.quote(module_name)}"
        res = self._shell(cmd, operation="start_ability", timeout_s=self._timeouts.launch_s)
        low = res.output.lower()
        started = res.exit_code == 0 and "error:" not in low and "failed" not in low
        if not started:
            return LaunchOutcome(started=False, output=res.output)
        if wait_ready_s > 0:
            ready = self.wait_app_ready(bundle_name, timeout_s=wait_ready_s)
            if not ready:
                return LaunchOutcome(
                    started=False,
                    output=(res.output.rstrip() + "\napp not ready before timeout").strip(),
                )
        return LaunchOutcome(started=True, output=res.output)

    def force_stop(self, bundle_name: str) -> None:
        self._require_cap(CapabilityName.APP_LIFECYCLE, "force_stop")
        require_non_empty(bundle_name, "bundle_name", "force_stop")
        res = self._shell(
            f"aa force-stop {shlex.quote(bundle_name)}",
            operation="force_stop",
            timeout_s=self._timeouts.clean_s,
        )
        if res.exit_code != 0 or _output_has_error(res.output):
            raise OperationFailedError(
                "force_stop",
                f"failed to force-stop {bundle_name}",
                exit_code=res.exit_code,
                output=res.output,
            )

    def _query_procs(self, bundle_name: str, *, include_mem: bool = False) -> list[tuple[int, str, str, int | None]]:
        qbundle = shlex.quote(bundle_name)
        mem_snip = ""
        if include_mem:
            mem_snip = (
                'pss=""; '
                'if [ -r "/proc/$p/smaps_rollup" ]; then pss=$(grep -m1 "^Pss:" "/proc/$p/smaps_rollup" 2>/dev/null); fi; '
                'if [ -z "$pss" ]; then hm=$(hidumper --mem "$p" 2>/dev/null | grep -E "^[[:space:]]*Total[[:space:]]+[0-9]+" | head -n1); echo "__MEM__|$p|$pss|$hm"; '
                'else echo "__MEM__|$p|$pss|"; fi; '
            )
        script = (
            f"B={qbundle}; "
            'ps -A -o pid=,args= 2>/dev/null | while read -r p c; do '
            'case "$c" in '
            '"$B"|"$B "*|"$B:"*) '
            'st=$(cat "/proc/$p/stat" 2>/dev/null); '
            'echo "__PROC__|$p|$c|$st"; '
            f"{mem_snip}"
            ';; '
            'esac; '
            'done'
        )
        res = self._shell(script, operation="process_state", timeout_s=self._timeouts.observe_s)
        if res.exit_code != 0 and "__PROC__|" not in res.output:
            raise OperationFailedError(
                "process_state",
                f"failed to inspect /proc for {bundle_name}",
                exit_code=res.exit_code,
                output=res.output,
            )
        return self._parse_proc_output(res.output, bundle_name)

    def _parse_proc_output(self, output: str, bundle_name: str) -> list[tuple[int, str, str, int | None]]:
        mem_by_pid: dict[int, int] = {}
        proc_rows: list[tuple[int, str, str]] = []
        for ln in output.splitlines():
            if ln.startswith("__MEM__|"):
                parts = ln.split("|", 3)
                if len(parts) == 4 and parts[1].isdigit():
                    pid = int(parts[1])
                    pss_val = _parse_pss_from_smaps(parts[2])
                    if pss_val is None:
                        pss_val = _parse_pss_from_hidumper_mem(parts[3])
                    if pss_val is not None:
                        mem_by_pid[pid] = pss_val
            elif ln.startswith("__PROC__|"):
                parts = ln.split("|", 3)
                if len(parts) == 4 and parts[1].isdigit():
                    pid = int(parts[1])
                    cmdline = parts[2].strip()
                    if _match_cmdline_bundle(cmdline, bundle_name):
                        proc_rows.append((pid, cmdline, parts[3]))
        out: list[tuple[int, str, str, int | None]] = []
        for pid, cmdline, stat_ln in proc_rows:
            out.append((pid, cmdline, stat_ln, mem_by_pid.get(pid)))
        out.sort(key=lambda row: (0 if row[1].split(" ", 1)[0] == bundle_name else 1, row[0]))
        return out

    def process_state(self, bundle_name: str) -> ProcessStatus:
        self._require_cap(CapabilityName.APP_LIFECYCLE, "process_state")
        require_non_empty(bundle_name, "bundle_name", "process_state")
        rows = self._query_procs(bundle_name, include_mem=False)
        if not rows:
            return ProcessStatus(alive=False)
        main_pid, _, main_stat, _ = rows[0]
        parsed_stat = _parse_stat_metrics(main_stat)
        start_tick = parsed_stat[0] if parsed_stat is not None else None
        return ProcessStatus(
            alive=True,
            pid=main_pid,
            start_tick=start_tick,
            pids=tuple(r[0] for r in rows),
        )

    def wait_app_ready(self, bundle_name: str, timeout_s: float = 30.0) -> bool:
        self._require_cap(CapabilityName.APP_LIFECYCLE, "wait_app_ready")
        require_non_empty(bundle_name, "bundle_name", "wait_app_ready")
        require_positive_timeout(timeout_s, "wait_app_ready")
        deadline = time.monotonic() + timeout_s
        while True:
            status = self.process_state(bundle_name)
            if status.alive:
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(min(0.25, max(0.01, deadline - time.monotonic())))

    def process_counters(self, bundle_name: str, *, identity_only: bool = False) -> ProcessCounters | None:
        self._require_cap(CapabilityName.PROC_COUNTERS, "process_counters")
        require_non_empty(bundle_name, "bundle_name", "process_counters")
        rows = self._query_procs(bundle_name, include_mem=not identity_only)
        if not rows:
            return None
        main_pid, _, main_stat, _ = rows[0]
        main_metrics = _parse_stat_metrics(main_stat)
        if main_metrics is None:
            return None
        main_start_tick, _ = main_metrics
        total_cpu_ns = 0
        total_pss_bytes = 0
        for _, _, stat_ln, pss in rows:
            m = _parse_stat_metrics(stat_ln)
            if m is not None:
                total_cpu_ns += m[1]
            if not identity_only and pss is not None:
                total_pss_bytes += pss
        return ProcessCounters(
            pid=main_pid,
            start_tick=main_start_tick,
            cpu_ns=total_cpu_ns,
            pss_bytes=0 if identity_only else total_pss_bytes,
        )

    def foreground_state(self, bundle_name: str) -> ForegroundState:
        self._require_cap(CapabilityName.LAYOUT, "foreground_state")
        require_non_empty(bundle_name, "bundle_name", "foreground_state")
        res = self._shell(
            "hidumper -s WindowManagerService -a -a 2>/dev/null",
            operation="foreground_state",
            timeout_s=self._timeouts.observe_s,
        )
        fg = self._parse_focus_from_wms(res.output, bundle_name)
        if fg != ForegroundState.UNKNOWN:
            return fg
        layout = self.dump_layout(fresh=True)
        if layout is None:
            return ForegroundState.UNKNOWN
        return ForegroundState.FOREGROUND if layout_contains_bundle(layout, bundle_name) else ForegroundState.BACKGROUND

    def _parse_focus_from_wms(self, output: str, bundle_name: str) -> ForegroundState:
        focus_lines = [ln.strip() for ln in output.splitlines() if "focus" in ln.lower() and "window" in ln.lower()]
        for ln in focus_lines:
            if bundle_name in ln:
                return ForegroundState.FOREGROUND
            if "." in ln:
                return ForegroundState.BACKGROUND
        return ForegroundState.UNKNOWN

    def discover_common_events(self, bundle_name: str) -> list[str]:
        self._require_cap(CapabilityName.COMMON_EVENT_DISCOVERY, "discover_common_events")
        require_non_empty(bundle_name, "bundle_name", "discover_common_events")
        res = self._shell(
            "cem dump 2>/dev/null",
            operation="discover_common_events",
            timeout_s=self._timeouts.utility_s,
        )
        if res.exit_code != 0 and not res.output.strip():
            return []
        events: list[str] = []
        seen: set[str] = set()
        current_matches = False
        for raw_ln in res.output.splitlines():
            ln = raw_ln.strip()
            if "BundleName:" in ln or "bundleName:" in ln:
                val = ln.split(":", 1)[1].strip()
                current_matches = val == bundle_name
            elif current_matches and ("Events:" in ln or "Event:" in ln):
                rhs = ln.split(":", 1)[1].strip().strip("[]")
                for token in re.split(r"[\s,]+", rhs):
                    tok = token.strip().strip("'\"")
                    if tok and tok not in seen:
                        seen.add(tok)
                        events.append(tok)
        return events

    def dispatch_intent(self, spec: IntentCommandSpec) -> IntentDispatchResult:
        self._require_cap(CapabilityName.INTENT_DISPATCH, "dispatch_intent")
        kind = spec.kind.strip().lower()
        parts: list[str]
        if kind in ("ability", "aa_start"):
            parts = ["aa", "start"]
            if spec.bundle_name:
                parts.extend(["-b", shlex.quote(spec.bundle_name)])
            if spec.ability_name:
                parts.extend(["-a", shlex.quote(spec.ability_name)])
            if spec.module_name:
                parts.extend(["-m", shlex.quote(spec.module_name)])
            if spec.action:
                parts.extend(["-A", shlex.quote(spec.action)])
            if spec.uri:
                parts.extend(["-U", shlex.quote(spec.uri)])
            if spec.mime_type:
                parts.extend(["-t", shlex.quote(spec.mime_type)])
            for entity in spec.entities:
                parts.extend(["-e", shlex.quote(entity)])
            if spec.flags is not None:
                parts.extend(["-f", str(int(spec.flags))])
            parts.extend(_format_want_params(spec.params))
        elif kind in ("common_event", "cem_publish"):
            event_name = require_non_empty(spec.event_name, "event_name", "dispatch_intent")
            parts = ["cem", "publish", "-e", shlex.quote(event_name)]
            if spec.ordered:
                parts.append("-o")
            if spec.sticky:
                parts.append("-s")
            if spec.permission:
                parts.extend(["-p", shlex.quote(spec.permission)])
            parts.extend(_format_want_params(spec.params))
        else:
            raise PreconditionError("dispatch_intent", f"unsupported intent kind: {spec.kind!r}")

        res = self._shell(" ".join(parts), operation="dispatch_intent", timeout_s=self._timeouts.launch_s)
        low = res.output.lower()
        ok = res.exit_code == 0 and "error:" not in low and "failed" not in low
        return IntentDispatchResult(exit_code=res.exit_code, acknowledged=ok, output=res.output)

    def dump_layout(self, *, fresh: bool = True) -> dict | None:
        self._require_cap(CapabilityName.LAYOUT, "dump_layout")
        tmp_path = f"/data/local/tmp/_hdk_layout_{uuid.uuid4().hex[:10]}.json"
        qtmp = shlex.quote(tmp_path)
        cmd = (
            f"uitest dumpLayout -p {qtmp} >/dev/null 2>&1; "
            f"rc=$?; "
            f"if [ $rc -eq 0 ] && [ -s {qtmp} ]; then "
            f"echo {_LAYOUT_BEGIN}; cat {qtmp}; echo ''; echo {_LAYOUT_END}; "
            f"fi; "
            f"rm -f {qtmp} 2>/dev/null; "
            f"exit $rc"
        )
        res = self._shell(cmd, operation="dump_layout", timeout_s=self._timeouts.observe_s)
        return self._extract_layout_from_output(res.output)

    def _extract_layout_from_output(self, output: str) -> dict | None:
        bidx = output.find(_LAYOUT_BEGIN)
        eidx = output.rfind(_LAYOUT_END)
        if bidx < 0 or eidx <= bidx:
            return _extract_json_object(output)
        chunk = output[bidx + len(_LAYOUT_BEGIN) : eidx].strip()
        return _extract_json_object(chunk)

    def perform_input(self, action: InputAction) -> InputReceipt:
        if action.kind == InputKind.RAW_EVENTS:
            self._require_cap(CapabilityName.INPUT_RAW_EVENTS, "perform_input")
        else:
            self._require_cap(CapabilityName.INPUT_UI, "perform_input")
        ui_cmd = _build_ui_input_command(action)
        cmd = f"({ui_cmd}) 2>&1; echo __HDK_ACT_RC__=$?"
        res = self._shell(cmd, operation="perform_input", timeout_s=self._timeouts.input_s)
        m = _ACT_RC_RE.search(res.output)
        act_rc = int(m.group(1)) if m else res.exit_code
        clean_out = _ACT_RC_RE.sub("", res.output).strip()
        ack = act_rc == 0 and not _output_has_error(clean_out)
        return InputReceipt(acknowledged=ack, detail=clean_out)

    def observe_step(
        self,
        bundle_name: str,
        *,
        action: InputAction | None = None,
        settle_ms: int = 0,
        collect_perf: bool = False,
        collect_crashes: bool = True,
        baseline: RunBaseline | None = None,
        known_crashes: set[str] | None = None,
        dump_layout: bool = True,
        wait_crash_s: float = 0.0,
    ) -> StepObservation:
        require_non_empty(bundle_name, "bundle_name", "observe_step")
        if action is not None:
            if action.kind == InputKind.RAW_EVENTS:
                self._require_cap(CapabilityName.INPUT_RAW_EVENTS, "observe_step")
            else:
                self._require_cap(CapabilityName.INPUT_UI, "observe_step")
        if collect_perf:
            self._require_cap(CapabilityName.PROC_COUNTERS, "observe_step")
        if dump_layout:
            self._require_cap(CapabilityName.LAYOUT, "observe_step")
        if collect_crashes:
            self._require_cap(CapabilityName.CRASH_COLLECTION, "observe_step")
        if not any((action, collect_perf, dump_layout, collect_crashes)):
            self._require_cap(CapabilityName.APP_LIFECYCLE, "observe_step")

        qbundle = shlex.quote(bundle_name)
        parts: list[str] = []
        if action is not None:
            ui_cmd = _build_ui_input_command(action)
            parts.append(f"({ui_cmd}) 2>&1; echo __HDK_ACT_RC__=$?")
        if settle_ms > 0:
            parts.append(f"sleep {settle_ms / 1000.0:.3f}")

        mem_snip = ""
        if collect_perf:
            mem_snip = (
                'pss=""; '
                'if [ -r "/proc/$p/smaps_rollup" ]; then pss=$(grep -m1 "^Pss:" "/proc/$p/smaps_rollup" 2>/dev/null); fi; '
                'if [ -z "$pss" ]; then hm=$(hidumper --mem "$p" 2>/dev/null | grep -E "^[[:space:]]*Total[[:space:]]+[0-9]+" | head -n1); echo "__MEM__|$p|$pss|$hm"; '
                'else echo "__MEM__|$p|$pss|"; fi; '
            )
        parts.append(
            f"B={qbundle}; "
            'ps -A -o pid=,args= 2>/dev/null | while read -r p c; do '
            'case "$c" in '
            '"$B"|"$B "*|"$B:"*) '
            'st=$(cat "/proc/$p/stat" 2>/dev/null); '
            'echo "__PROC__|$p|$c|$st"; '
            f"{mem_snip}"
            ';; '
            'esac; '
            'done'
        )
        parts.append('hidumper -s WindowManagerService -a -a 2>/dev/null | grep -i "focus" | head -n 4 || true')
        if dump_layout:
            tmp_path = f"/data/local/tmp/_hdk_layout_{uuid.uuid4().hex[:10]}.json"
            qtmp = shlex.quote(tmp_path)
            parts.append(
                f"if uitest dumpLayout -p {qtmp} >/dev/null 2>&1 && [ -s {qtmp} ]; then "
                f"echo {_LAYOUT_BEGIN}; cat {qtmp}; echo ''; echo {_LAYOUT_END}; "
                f"fi; rm -f {qtmp} 2>/dev/null"
            )

        t0 = time.monotonic()
        res = self._shell("; ".join(parts), operation="observe_step", timeout_s=self._timeouts.observe_s)
        wall_ms = (time.monotonic() - t0) * 1000.0

        act_ack = True
        if action is not None:
            m = _ACT_RC_RE.search(res.output)
            act_rc = int(m.group(1)) if m else res.exit_code
            act_ack = act_rc == 0 and not _output_has_error(res.output.split("__PROC__|", 1)[0])

        proc_rows = self._parse_proc_output(res.output, bundle_name)
        alive: bool | None = bool(proc_rows)
        cpu_ns: int | None = None
        pss_bytes: int | None = None
        if collect_perf and proc_rows:
            total_cpu = 0
            total_pss = 0
            has_pss = False
            for _, _, stat_ln, pss in proc_rows:
                sm = _parse_stat_metrics(stat_ln)
                if sm is not None:
                    total_cpu += sm[1]
                if pss is not None:
                    total_pss += pss
                    has_pss = True
            cpu_ns = total_cpu
            pss_bytes = total_pss if has_pss else 0

        layout_obj = self._extract_layout_from_output(res.output) if dump_layout else None
        dump_failed = dump_layout and layout_obj is None

        fg = self._parse_focus_from_wms(res.output, bundle_name)
        if fg == ForegroundState.UNKNOWN and layout_obj is not None:
            fg = ForegroundState.FOREGROUND if layout_contains_bundle(layout_obj, bundle_name) else ForegroundState.BACKGROUND

        crashes: tuple[CrashInfo, ...] = ()
        if collect_crashes:
            known = known_crashes if known_crashes is not None else set()
            effective_wait = wait_crash_s if alive is False and wait_crash_s > 0 else 0.0
            crashes = tuple(
                self.collect_new_crashes(
                    bundle_name,
                    known,
                    baseline=baseline,
                    wait_s=effective_wait,
                    finalize_pending=alive is False,
                )
            )

        return StepObservation(
            alive=alive,
            action_acknowledged=act_ack,
            layout=layout_obj,
            crashes=crashes,
            foreground=fg,
            cpu_ns=cpu_ns,
            pss_bytes=pss_bytes,
            wall_ms=wall_ms,
            dump_failed=dump_failed,
            raw_detail="",
        )

    def dismiss_system_dialog(
        self,
        target_bundle: str,
        *,
        allow_unknown_owner: bool = False,
        labels: tuple[str, ...] | None = None,
    ) -> tuple[int, int] | None:
        self._require_cap(CapabilityName.LAYOUT, "dismiss_system_dialog")
        self._require_cap(CapabilityName.INPUT_UI, "dismiss_system_dialog")
        require_non_empty(target_bundle, "target_bundle", "dismiss_system_dialog")
        layout = self.dump_layout(fresh=True)
        center = find_system_dismiss_center(
            layout,
            target_bundle,
            dismiss_labels=labels if labels is not None else SYSTEM_DISMISS_LABELS,
            allow_unknown_owner=allow_unknown_owner,
        )
        if center is None:
            return None
        self.perform_input(InputAction(kind=InputKind.CLICK, x=center[0], y=center[1]))
        return center

    def capture_screenshot(self, output_path: Path | None = None) -> bytes:
        self._require_cap(CapabilityName.SCREENSHOT, "capture_screenshot")
        try:
            return self._device.capture_screenshot(
                local_path=output_path,
                timeout_s=self._timeouts.screenshot_s,
            )
        except ConnectionFailedError:
            self._state = SessionState.FAILED
            raise

    def list_crashes(
        self,
        bundle_name: str,
        *,
        baseline: RunBaseline | None = None,
        include_pending: bool = False,
    ) -> CrashCursorSnapshot:
        self._require_cap(CapabilityName.CRASH_COLLECTION, "list_crashes")
        require_non_empty(bundle_name, "bundle_name", "list_crashes")
        base_set = baseline.baseline_crashes if baseline is not None else frozenset()
        fault_dirs = self._device.capabilities().faultlog_dirs

        records: list[str] = []
        foreign: set[str] = set()
        seen_rec: set[str] = set()
        list_errors = 0
        sources: list[str] = []

        if fault_dirs:
            qbundle = shlex.quote(bundle_name)
            script_parts: list[str] = []
            for fdir in fault_dirs:
                qd = shlex.quote(fdir)
                is_temp = fdir.rstrip("/") == FAULTLOG_TEMP_DIR
                if is_temp:
                    skip_names = sorted(base_set | self._known_foreign_temp)
                    if skip_names and len(skip_names) <= 200:
                        case_pat = "|".join(shlex.quote(n) for n in skip_names)
                        skip_clause = f'case "$bn" in {case_pat}) echo "__FOREIGN__|$bn"; continue ;; esac; '
                    else:
                        skip_clause = ""
                    script_parts.append(
                        f'if [ -d {qd} ]; then echo "__DIR__|temp|{fdir}"; '
                        f'for f in {qd}/*; do [ -f "$f" ] || continue; '
                        f'bn=${{f##*/}}; '
                        f'{skip_clause}'
                        f'if head -n 40 "$f" 2>/dev/null | grep -q -F -- {qbundle}; then echo "__MATCH__|$bn"; '
                        f'else echo "__FOREIGN__|$bn"; fi; '
                        f'done; else echo "__MISSING__|{fdir}"; fi'
                    )
                else:
                    script_parts.append(
                        f'if [ -d {qd} ]; then echo "__DIR__|faultlogger|{fdir}"; '
                        f'ls -1 {qd} 2>/dev/null || echo "__LS_ERR__|{fdir}"; '
                        f'else echo "__MISSING__|{fdir}"; fi'
                    )
            res = self._shell("; ".join(script_parts), operation="list_crashes", timeout_s=self._timeouts.observe_s)
            if res.exit_code != 0 and "__DIR__|" not in res.output and "__MISSING__|" not in res.output:
                raise OperationFailedError(
                    "list_crashes",
                    "failed to list faultlog directories",
                    exit_code=res.exit_code,
                    output=res.output,
                )

            mode = ""
            for raw_ln in res.output.splitlines():
                ln = raw_ln.strip()
                if not ln:
                    continue
                if ln.startswith("__DIR__|"):
                    _, mode, _ = ln.split("|", 2)
                    if mode and mode not in sources:
                        sources.append(mode)
                    continue
                if ln.startswith("__MISSING__|"):
                    mode = ""
                    continue
                if ln.startswith("__LS_ERR__|"):
                    list_errors += 1
                    continue
                if ln.startswith("__MATCH__|"):
                    name = ln.split("|", 1)[1].strip()
                    if name and name not in base_set and name not in seen_rec:
                        seen_rec.add(name)
                        records.append(name)
                    continue
                if ln.startswith("__FOREIGN__|"):
                    name = ln.split("|", 1)[1].strip()
                    if name and name not in base_set:
                        foreign.add(name)
                        self._known_foreign_temp.add(name)
                    continue
                if mode == "faultlogger":
                    if ln in base_set:
                        continue
                    if matches_bundle_faultlog(ln, bundle_name):
                        if ln not in seen_rec:
                            seen_rec.add(ln)
                            records.append(ln)
                    else:
                        foreign.add(ln)

        if self.supports(CapabilityName.HILOG):
            if "hilog" not in sources:
                sources.append("hilog")
            hpat = rf"/{re.escape(bundle_name)}(:[^/ ]+)?/AppKit:"
            hlines = self.read_hilog(hpat, since=baseline)
            hblocks = parse_appkit_hilog_crashes(
                "\n".join(hlines),
                bundle_name,
                include_pending_headers=include_pending,
            )
            for hname, hbody in hblocks.items():
                self._hilog_cache[hname] = hbody
                if hname not in base_set and hname not in seen_rec:
                    seen_rec.add(hname)
                    records.append(hname)

        src = "+".join(s for s in sources if s) or "none"
        return CrashCursorSnapshot(
            records=tuple(records),
            foreign_records=frozenset(foreign),
            source=src,
            list_errors=list_errors,
        )

    def read_crash_report(self, record_id: str, *, baseline: RunBaseline | None = None) -> str:
        self._require_cap(CapabilityName.CRASH_COLLECTION, "read_crash_report")
        require_non_empty(record_id, "record_id", "read_crash_report")
        if record_id.startswith("hilog-jscrash-"):
            if record_id in self._hilog_cache:
                return self._hilog_cache[record_id]
            if self.supports(CapabilityName.HILOG):
                bundle_hint = baseline.bundle_name if baseline is not None else ""
                if not bundle_hint:
                    parts = record_id.split("-")
                    if len(parts) >= 3:
                        bundle_hint = parts[2]
                if bundle_hint:
                    hpat = rf"/{re.escape(bundle_hint)}(:[^/ ]+)?/AppKit:"
                    hblocks = parse_appkit_hilog_crashes(
                        "\n".join(self.read_hilog(hpat, since=baseline)),
                        bundle_hint,
                        include_pending_headers=True,
                    )
                    self._hilog_cache.update(hblocks)
                    if record_id in hblocks:
                        return hblocks[record_id]
            raise OperationFailedError("read_crash_report", f"hilog crash record not found: {record_id}")

        target_name = Path(record_id).name
        if "/" in record_id and record_id.startswith("/"):
            cmd = f"cat {shlex.quote(record_id)}"
        else:
            fault_dirs = self._device.capabilities().faultlog_dirs
            checks = " || ".join(
                f'{{ [ -f {shlex.quote(f"{d}/{target_name}")} ] && cat {shlex.quote(f"{d}/{target_name}")}; }}'
                for d in fault_dirs
            )
            if not checks:
                raise OperationFailedError("read_crash_report", f"no faultlog directories configured for {record_id}")
            cmd = f"({checks})"
        res = self._shell(cmd, operation="read_crash_report", timeout_s=self._timeouts.observe_s)
        if res.exit_code != 0 or not res.output:
            raise OperationFailedError(
                "read_crash_report",
                f"failed to read crash report {record_id}",
                exit_code=res.exit_code,
                output=res.output,
            )
        return res.output

    def collect_new_crashes(
        self,
        bundle_name: str,
        known: set[str],
        *,
        baseline: RunBaseline | None = None,
        wait_s: float = 0.0,
        finalize_pending: bool = False,
    ) -> list[CrashInfo]:
        self._require_cap(CapabilityName.CRASH_COLLECTION, "collect_new_crashes")
        require_non_empty(bundle_name, "bundle_name", "collect_new_crashes")
        base_known = set(known)
        if baseline is not None:
            base_known.update(baseline.baseline_crashes)

        deadline = time.monotonic() + max(0.0, wait_s)
        snap = self.list_crashes(bundle_name, baseline=baseline, include_pending=finalize_pending)
        candidates = [r for r in snap.records if r not in base_known]

        while not candidates and time.monotonic() < deadline:
            time.sleep(min(0.25, max(0.01, deadline - time.monotonic())))
            snap = self.list_crashes(bundle_name, baseline=baseline, include_pending=finalize_pending)
            candidates = [r for r in snap.records if r not in base_known]

        out: list[CrashInfo] = []
        for rec_id in candidates:
            try:
                raw = self.read_crash_report(rec_id, baseline=baseline)
            except OperationFailedError:
                continue
            ver = verify_fault_evidence(rec_id, raw, bundle_name)
            while not ver.valid and ver.reason in ("unclosed_hilog_block", "missing_stack") and time.monotonic() < deadline:
                time.sleep(min(0.25, max(0.01, deadline - time.monotonic())))
                self._hilog_cache.pop(rec_id, None)
                if rec_id.startswith("hilog-jscrash-"):
                    self.list_crashes(bundle_name, baseline=baseline, include_pending=finalize_pending)
                try:
                    raw = self.read_crash_report(rec_id, baseline=baseline)
                except OperationFailedError:
                    break
                ver = verify_fault_evidence(rec_id, raw, bundle_name)

            if not ver.valid:
                continue
            parsed = ver.parsed
            out.append(
                CrashInfo(
                    bundle=parsed.get("module") or bundle_name,
                    error_name=parsed.get("error_name", ""),
                    error_message=parsed.get("error_message", ""),
                    stacktrace=parsed.get("stacktrace", ""),
                    raw=raw,
                    faultlog=rec_id,
                    fault_type=parsed.get("fault_type", "unknown"),
                    pid=parsed.get("pid", ""),
                    timestamp=parsed.get("timestamp", ""),
                    stack_confirmed=ver.closed,
                )
            )
        return out

    def list_native_crash_records(self, bundle_name: str) -> list[NativeCrashArchiveRow]:
        self._require_cap(CapabilityName.NATIVE_CRASH_ARCHIVE, "list_native_crash_records")
        require_non_empty(bundle_name, "bundle_name", "list_native_crash_records")
        res = self._shell("faultlog -l 2>&1", operation="list_native_crash_records", timeout_s=self._timeouts.utility_s)
        rows: list[NativeCrashArchiveRow] = []
        if res.exit_code == 0 and not _output_has_error(res.output):
            for ln in res.output.splitlines():
                s = ln.strip()
                if not s or bundle_name not in s:
                    continue
                cols = s.split()
                rec_id = cols[0]
                ts = cols[1] if len(cols) > 1 else ""
                reason = cols[2] if len(cols) > 2 else ""
                proc = cols[-1] if len(cols) > 3 else bundle_name
                rows.append(
                    NativeCrashArchiveRow(
                        record_id=rec_id,
                        timestamp=ts,
                        reason=reason,
                        process=proc,
                        raw_row=s,
                    )
                )
            return rows

        for fdir in self._device.capabilities().faultlog_dirs:
            if "faultlogger" not in fdir:
                continue
            ls_res = self._shell(f"ls -1 {shlex.quote(fdir)} 2>/dev/null || true", operation="list_native_crash_records", timeout_s=self._timeouts.utility_s)
            for fname in ls_res.output.splitlines():
                name = fname.strip()
                if not name or not matches_bundle_faultlog(name, bundle_name):
                    continue
                if not (name.startswith("cppcrash-") or name.startswith("jscrash-") or name.startswith("appfreeze-")):
                    continue
                fpath = f"{fdir}/{name}"
                rows.append(
                    NativeCrashArchiveRow(
                        record_id=name,
                        timestamp="",
                        reason=name.split("-", 1)[0],
                        process=bundle_name,
                        raw_row=name,
                        archive_path=fpath,
                    )
                )
        return rows

    def read_native_crash_record(self, record_id: str) -> str:
        self._require_cap(CapabilityName.NATIVE_CRASH_ARCHIVE, "read_native_crash_record")
        require_non_empty(record_id, "record_id", "read_native_crash_record")
        res = self._shell(
            f"faultlog -p {shlex.quote(record_id)} 2>&1",
            operation="read_native_crash_record",
            timeout_s=self._timeouts.utility_s,
        )
        if res.exit_code == 0 and res.output.strip() and not _output_has_error(res.output):
            return res.output
        return self.read_crash_report(record_id)

    def read_hilog(
        self,
        pattern: str = "",
        *,
        since: RunBaseline | None = None,
        max_lines: int = 0,
    ) -> list[str]:
        self._require_cap(CapabilityName.HILOG, "read_hilog")
        if pattern:
            cmd = f"hilog -x | grep -E -- {shlex.quote(pattern)} || true"
            if max_lines > 0:
                cmd = f"({cmd}) | tail -n {int(max_lines)}"
        elif max_lines > 0 and since is None:
            cmd = f"hilog -z {int(max_lines)}"
        else:
            cmd = "hilog -x"
        res = self._shell(cmd, operation="read_hilog", timeout_s=self._timeouts.observe_s)
        output = res.output.strip()
        diagnostic = re.fullmatch(r"[^\n]+ \[CODE: -\d+\]", output) and not _HILOG_TS_RE.match(output)
        if res.exit_code != 0 or diagnostic:
            raise OperationFailedError(
                "read_hilog",
                "hilog read failed",
                exit_code=res.exit_code,
                output=res.output,
            )
        lines = [ln.rstrip("\r") for ln in res.output.splitlines() if ln.strip()]
        if since is not None and since.device_clock is not None:
            cutoff = since.device_clock.replace(microsecond=0) - timedelta(seconds=1)
            filtered: list[str] = []
            for ln in lines:
                dt = _parse_hilog_dt(ln, since.device_clock)
                if dt is None or dt >= cutoff:
                    filtered.append(ln)
            lines = filtered
        if pattern:
            rx = re.compile(pattern)
            lines = [ln for ln in lines if rx.search(ln)]
        if max_lines > 0 and len(lines) > max_lines:
            lines = lines[-max_lines:]
        return lines

    def read_faultlog_publications(self) -> list[str]:
        self._require_cap(CapabilityName.FAULTLOG_PUBLICATION, "read_faultlog_publications")
        if self.supports(CapabilityName.HILOG):
            return self.read_hilog(r"FAULTLOGGER|FaultLogger|SaveFaultLog|faultlogger/")
        lines: list[str] = []
        for fdir in self._device.capabilities().faultlog_dirs:
            res = self._shell(
                f"ls -1 {shlex.quote(fdir)} 2>/dev/null || true",
                operation="read_faultlog_publications",
                timeout_s=self._timeouts.observe_s,
            )
            lines.extend(f"{fdir}/{ln.strip()}" for ln in res.output.splitlines() if ln.strip())
        return lines

    def push_file(self, local_path: Path, remote_path: str, *, timeout_s: float = 120.0) -> None:
        self._require_cap(CapabilityName.FILE_TRANSFER, "push_file")
        require_non_empty(remote_path, "remote_path", "push_file")
        require_positive_timeout(timeout_s, "push_file")
        path = Path(local_path)
        if not path.is_file():
            raise PreconditionError("push_file", f"local file does not exist: {path}")
        try:
            self._device.push_file(path, remote_path, timeout_s=timeout_s)
        except ConnectionFailedError:
            self._state = SessionState.FAILED
            raise

    def pull_file(
        self,
        remote_path: str,
        local_path: Path,
        *,
        compress: bool = False,
        timeout_s: float = 120.0,
    ) -> None:
        self._require_cap(CapabilityName.FILE_TRANSFER, "pull_file")
        require_non_empty(remote_path, "remote_path", "pull_file")
        require_positive_timeout(timeout_s, "pull_file")
        try:
            self._device.pull_file(remote_path, Path(local_path), compress=compress, timeout_s=timeout_s)
        except ConnectionFailedError:
            self._state = SessionState.FAILED
            raise

    def bind_reverse_port(self, device_port: int, host_port: int) -> bool:
        self._require_cap(CapabilityName.REVERSE_PORT, "bind_reverse_port")
        try:
            return self._device.bind_reverse_port(device_port, host_port, timeout_s=self._timeouts.utility_s)
        except ConnectionFailedError:
            self._state = SessionState.FAILED
            raise

    def read_system_load(self) -> HostLoadReading:
        self._require_cap(CapabilityName.TARGET_UTILITY, "read_system_load")
        res = self._shell(
            "cat /proc/loadavg && echo '---' && cat /proc/uptime",
            operation="read_system_load",
            timeout_s=10.0,
        )
        if res.exit_code != 0 or "---" not in res.output:
            raise OperationFailedError(
                "read_system_load",
                "failed to read /proc loadavg and uptime",
                exit_code=res.exit_code,
                output=res.output,
            )
        top, bot = res.output.split("---", 1)
        load_toks = top.strip().split()
        up_toks = bot.strip().split()
        if len(load_toks) < 3 or not up_toks:
            raise OperationFailedError("read_system_load", f"malformed /proc load output: {res.output!r}")
        try:
            loads = (float(load_toks[0]), float(load_toks[1]), float(load_toks[2]))
            uptime_s = float(up_toks[0])
        except ValueError as exc:
            raise OperationFailedError("read_system_load", f"invalid numbers in /proc output: {res.output!r}", cause=exc) from exc
        return HostLoadReading(loadavg_1_5_15=loads, uptime_s=uptime_s, raw=res.output.strip())

    def execute_target_utility(self, command: str, *, timeout_s: float = 30.0) -> UtilityResult:
        self._require_cap(CapabilityName.TARGET_UTILITY, "execute_target_utility")
        require_non_empty(command, "command", "execute_target_utility")
        require_positive_timeout(timeout_s, "execute_target_utility")
        tokens = command.strip().split()
        if tokens and tokens[0] == "hiperf":
            self._require_cap(CapabilityName.HW_PMU, "execute_target_utility")
        res = self._shell(command, operation="execute_target_utility", timeout_s=timeout_s)
        return UtilityResult(exit_code=res.exit_code, output=res.output)

    def release(self) -> None:
        if self._state == SessionState.RELEASED:
            return
        try:
            if self._releaser is not None:
                self._releaser(self._device)
            else:
                self._device.release()
        finally:
            self._state = SessionState.RELEASED

    def __enter__(self) -> HarmonyKitDevice:
        self._require_ready("__enter__")
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> bool:
        try:
            self.release()
        except Exception as cleanup_exc:
            if exc_val is not None:
                if isinstance(exc_val, ContractError):
                    exc_val.with_cleanup_error(cleanup_exc)
                return False
            raise
        return False


def _format_want_params(params: tuple[tuple[str, str, object], ...]) -> list[str]:
    out: list[str] = []
    for ptype, key, val in params:
        flag = ptype if ptype.startswith("--") else f"--{ptype}"
        if isinstance(val, bool):
            val_str = "true" if val else "false"
        else:
            val_str = str(val)
        out.extend([flag, shlex.quote(key), shlex.quote(val_str)])
    return out


class HarmonyKitProvider:
    def __init__(
        self,
        device_provider: DeviceProvider,
        *,
        timeouts: CapabilityTimeouts | None = None,
    ) -> None:
        self._device_provider = device_provider
        self._timeouts = timeouts or CapabilityTimeouts()
        self._active: list[HarmonyKitDevice] = []
        self._closed = False

    @property
    def provider_name(self) -> str:
        return self._device_provider.provider_name

    @property
    def device_kind(self) -> DeviceKind:
        return self._device_provider.device_kind

    @property
    def concurrency_policy(self) -> SlotConcurrency:
        return SlotConcurrency.EXCLUSIVE_PER_DEVICE

    def acquire_device(self, *, ttl_s: int = 3600, timeout_s: float = 240.0) -> HarmonyKitDevice:
        return self.acquire_devices(1, ttl_s=ttl_s, timeout_s=timeout_s)[0]

    def acquire_devices(self, count: int, *, ttl_s: int = 3600, timeout_s: float = 240.0) -> list[HarmonyKitDevice]:
        if self._closed:
            raise InvalidStateError("acquire_devices", "closed", ("open",))
        if type(count) is not int or count < 1:
            raise PreconditionError("acquire_devices", f"count must be >= 1, got {count!r}")
        if type(ttl_s) is not int or ttl_s < 1:
            raise PreconditionError("acquire_devices", f"ttl_s must be >= 1, got {ttl_s!r}")
        require_positive_timeout(timeout_s, "acquire_devices")

        managed_devices = self._device_provider.acquire(count, ttl_s=ttl_s, timeout_s=timeout_s)
        wrapped = [
            HarmonyKitDevice(dev, timeouts=self._timeouts, releaser=self._device_provider.release)
            for dev in managed_devices
        ]
        self._active.extend(wrapped)
        return wrapped

    def release_device(self, device: TestDeviceContract) -> None:
        device.release()
        self._active = [d for d in self._active if d is not device and d.state != SessionState.RELEASED]

    def _release_batch(self, devices: Iterable[HarmonyKitDevice], active_exc: BaseException | None) -> None:
        first_cleanup_err: Exception | None = None
        for dev in devices:
            try:
                self.release_device(dev)
            except Exception as exc:
                if first_cleanup_err is None:
                    first_cleanup_err = exc
        if first_cleanup_err is not None:
            if active_exc is not None:
                if isinstance(active_exc, ContractError):
                    active_exc.with_cleanup_error(first_cleanup_err)
                return
            raise first_cleanup_err

    def run_on_devices(
        self,
        items: Sequence[T],
        worker_fn: Callable[[TestDeviceContract, T], R],
        *,
        count: int = 1,
        ttl_s: int = 3600,
        timeout_s: float = 240.0,
    ) -> list[tuple[T, R]]:
        if self._closed:
            raise InvalidStateError("run_on_devices", "closed", ("open",))
        if type(count) is not int or count < 1:
            raise PreconditionError("run_on_devices", f"count must be >= 1, got {count!r}")
        if not items:
            return []

        slot_count = min(count, len(items))
        devices = self.acquire_devices(slot_count, ttl_s=ttl_s, timeout_s=timeout_s)
        work_q: queue.Queue[tuple[int, T]] = queue.Queue()
        for idx, item in enumerate(items):
            work_q.put((idx, item))

        results: list[tuple[T, R] | None] = [None] * len(items)
        active_exc: BaseException | None = None
        try:
            def _worker(dev: HarmonyKitDevice) -> None:
                while True:
                    try:
                        idx, item = work_q.get_nowait()
                    except queue.Empty:
                        return
                    try:
                        res = worker_fn(dev, item)
                        results[idx] = (item, res)
                    finally:
                        work_q.task_done()

            with ThreadPoolExecutor(max_workers=len(devices)) as pool:
                futs = [pool.submit(_worker, dev) for dev in devices]
                for fut in futs:
                    fut.result()
        except BaseException as exc:
            active_exc = exc
            raise
        finally:
            self._release_batch(devices, active_exc)

        return [r for r in results if r is not None]

    def run_worker_slots(
        self,
        slot_count: int,
        slot_worker_fn: Callable[[TestDeviceContract, int], R],
        *,
        ttl_s: int = 3600,
        timeout_s: float = 240.0,
    ) -> list[R]:
        if self._closed:
            raise InvalidStateError("run_worker_slots", "closed", ("open",))
        if type(slot_count) is not int or slot_count < 1:
            raise PreconditionError("run_worker_slots", f"slot_count must be >= 1, got {slot_count!r}")

        devices = self.acquire_devices(slot_count, ttl_s=ttl_s, timeout_s=timeout_s)
        out: dict[int, R] = {}
        active_exc: BaseException | None = None
        try:
            def _slot(slot_idx: int, dev: HarmonyKitDevice) -> None:
                out[slot_idx] = slot_worker_fn(dev, slot_idx)

            with ThreadPoolExecutor(max_workers=slot_count) as pool:
                futs = [pool.submit(_slot, i, dev) for i, dev in enumerate(devices)]
                for fut in futs:
                    fut.result()
        except BaseException as exc:
            active_exc = exc
            raise
        finally:
            self._release_batch(devices, active_exc)

        return [out[i] for i in range(slot_count)]

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        remaining = list(self._active)
        self._active.clear()
        self._release_batch(remaining, None)
        self._device_provider.close()

    def __enter__(self) -> HarmonyKitProvider:
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> bool:
        try:
            self.close()
        except Exception as cleanup_exc:
            if exc_val is not None:
                if isinstance(exc_val, ContractError):
                    exc_val.with_cleanup_error(cleanup_exc)
                return False
            raise
        return False
