from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Callable, Protocol, Sequence, TypeVar, runtime_checkable

from harmony_device_kit.contracts.device import DeviceKind
from harmony_device_kit.contracts.errors import InvalidStateError, UnsupportedCapabilityError
from harmony_device_kit.faultlog import CrashInfo

T = TypeVar("T")
R = TypeVar("R")


class SessionState(str, Enum):
    READY = "ready"
    FAILED = "failed"
    RELEASED = "released"


VALID_SESSION_TRANSITIONS: dict[SessionState, frozenset[SessionState]] = {
    SessionState.READY: frozenset({SessionState.FAILED, SessionState.RELEASED}),
    SessionState.FAILED: frozenset({SessionState.RELEASED}),
    SessionState.RELEASED: frozenset(),
}


def require_session_state(
    actual: SessionState,
    allowed: tuple[SessionState, ...],
    operation: str,
) -> None:
    if actual not in allowed:
        raise InvalidStateError(operation, actual.value, tuple(s.value for s in allowed))


class CapabilityName(str, Enum):
    LAYOUT = "layout"
    INPUT_UI = "input_ui"
    INPUT_RAW_EVENTS = "input_raw_events"
    INTENT_DISPATCH = "intent_dispatch"
    COMMON_EVENT_DISCOVERY = "common_event_discovery"
    APP_LIFECYCLE = "app_lifecycle"
    CRASH_COLLECTION = "crash_collection"
    NATIVE_CRASH_ARCHIVE = "native_crash_archive"
    FAULTLOG_PUBLICATION = "faultlog_publication"
    HILOG = "hilog"
    PROC_COUNTERS = "proc_counters"
    HW_PMU = "hw_pmu"
    SCREENSHOT = "screenshot"
    FILE_TRANSFER = "file_transfer"
    REVERSE_PORT = "reverse_port"
    PACKAGE_INSTALL = "package_install"
    BUNDLE_QUERY = "bundle_query"
    TARGET_UTILITY = "target_utility"
    KERNEL_UPROBES = "kernel_uprobes"


class SlotConcurrency(str, Enum):
    EXCLUSIVE_PER_DEVICE = "exclusive_per_device"


@dataclass(frozen=True)
class CapabilityTimeouts:
    ready_s: float = 30.0
    install_s: float = 300.0
    launch_s: float = 45.0
    clean_s: float = 25.0
    observe_s: float = 60.0
    input_s: float = 15.0
    crash_wait_s: float = 4.0
    screenshot_s: float = 30.0
    transfer_s: float = 120.0
    utility_s: float = 60.0


@dataclass(frozen=True)
class CapabilityContractConstraints:
    no_direct_device_transport: bool = True
    no_address_or_port_dependency: bool = True
    no_fleet_dependency: bool = True
    no_implicit_retry_or_recovery: bool = True
    explicit_unsupported_error: bool = True


CAPABILITY_CONTRACT_CONSTRAINTS = CapabilityContractConstraints()


@dataclass(frozen=True)
class TargetCapabilities:
    device_kind: DeviceKind
    capabilities: frozenset[CapabilityName] = field(default_factory=frozenset)
    screen_size: tuple[int, int] = (1080, 2340)

    def supports(self, cap: CapabilityName | str) -> bool:
        try:
            key = cap if isinstance(cap, CapabilityName) else CapabilityName(cap)
        except ValueError:
            return False
        return key in self.capabilities

    def require(self, cap: CapabilityName | str, operation: str) -> None:
        key = cap if isinstance(cap, CapabilityName) else CapabilityName(cap)
        if key not in self.capabilities:
            raise UnsupportedCapabilityError(key.value, operation)


class InputKind(str, Enum):
    CLICK = "click"
    LONG_CLICK = "long_click"
    SWIPE = "swipe"
    BACK = "back"
    KEY = "key"
    TEXT = "text"
    CLEAR_AND_TEXT = "clear_and_text"
    RAW_EVENTS = "raw_events"


@dataclass(frozen=True)
class InputAction:
    kind: InputKind
    x: int = 0
    y: int = 0
    x2: int = 0
    y2: int = 0
    velocity: int = 800
    duration_ms: int = 0
    key: str = ""
    text: str = ""
    clear: bool = True
    fast_text: bool = False
    raw_events: tuple[dict, ...] = ()
    screen_width: int = 0
    screen_height: int = 0


@dataclass(frozen=True)
class InputReceipt:
    acknowledged: bool
    detail: str = ""


@dataclass(frozen=True)
class RunBaseline:
    bundle_name: str
    marker_id: str
    start_ts: str
    device_clock: datetime | None
    baseline_crashes: frozenset[str] = field(default_factory=frozenset)
    crash_source: str | None = None


@dataclass(frozen=True)
class ProcessStatus:
    alive: bool | None
    pid: int | None = None
    start_tick: int | None = None
    pids: tuple[int, ...] = ()


@dataclass(frozen=True)
class ProcessCounters:
    pid: int
    start_tick: int
    cpu_ns: int
    pss_bytes: int


class ForegroundState(str, Enum):
    FOREGROUND = "foreground"
    BACKGROUND = "background"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class LaunchOutcome:
    started: bool
    output: str = ""


@dataclass(frozen=True)
class InstallOutcome:
    installed: bool
    output: str = ""


@dataclass(frozen=True)
class BundleModuleInfo:
    module_name: str
    hap_path: str
    sha256: str = ""
    abilities: tuple[str, ...] = ()


@dataclass(frozen=True)
class BundleRuntimeInfo:
    bundle_name: str
    entry_module: str
    uid: int | None
    abilities: tuple[str, ...]
    modules: tuple[BundleModuleInfo, ...]
    version_code: int | None = None
    version_name: str = ""


@dataclass(frozen=True)
class IntentCommandSpec:
    kind: str
    bundle_name: str = ""
    ability_name: str = ""
    module_name: str = ""
    action: str = ""
    uri: str = ""
    mime_type: str = ""
    entities: tuple[str, ...] = ()
    flags: int | None = None
    params: tuple[tuple[str, str, object], ...] = ()
    event_name: str = ""
    ordered: bool = False
    sticky: bool = False
    permission: str = ""


@dataclass(frozen=True)
class IntentDispatchResult:
    exit_code: int
    acknowledged: bool
    output: str = ""


@dataclass(frozen=True)
class StepObservation:
    alive: bool | None
    action_acknowledged: bool
    layout: dict | None
    crashes: tuple[CrashInfo, ...]
    foreground: ForegroundState = ForegroundState.UNKNOWN
    cpu_ns: int | None = None
    pss_bytes: int | None = None
    wall_ms: float = 0.0
    dump_failed: bool = False
    raw_detail: str = ""


@dataclass(frozen=True)
class CrashCursorSnapshot:
    records: tuple[str, ...]
    foreign_records: frozenset[str]
    source: str
    list_errors: int = 0


@dataclass(frozen=True)
class NativeCrashArchiveRow:
    record_id: str
    timestamp: str
    reason: str
    process: str
    raw_row: str
    archive_path: str = ""


@dataclass(frozen=True)
class HostLoadReading:
    loadavg_1_5_15: tuple[float, float, float]
    uptime_s: float
    raw: str


@dataclass(frozen=True)
class UtilityResult:
    exit_code: int
    output: str


@runtime_checkable
class TestDeviceContract(Protocol):
    @property
    def handle_id(self) -> str: ...

    @property
    def state(self) -> SessionState: ...

    def capabilities(self, refresh: bool = False) -> TargetCapabilities: ...

    def supports(self, cap: CapabilityName | str) -> bool: ...

    def is_ready(self) -> bool: ...

    def ability_service_ready(self) -> bool: ...

    def wake_and_unlock(self) -> None: ...

    def device_clock(self) -> datetime: ...

    def install_package(self, hap_path: Path, *, timeout_s: float = 300.0) -> InstallOutcome: ...

    def uninstall_package(self, bundle_name: str) -> None: ...

    def is_installed(self, bundle_name: str) -> bool: ...

    def query_bundle_info(self, bundle_name: str, *, include_hashes: bool = False) -> BundleRuntimeInfo | None: ...

    def clean_app_state(
        self,
        bundle_name: str,
        *,
        clear_data: bool = True,
        clear_faultlogs: bool = True,
        clear_hilog: bool = False,
        mark_start: bool = True,
    ) -> RunBaseline: ...

    def start_ability(
        self,
        bundle_name: str,
        ability_name: str,
        *,
        module_name: str | None = None,
        wait_ready_s: float = 0.0,
    ) -> LaunchOutcome: ...

    def force_stop(self, bundle_name: str) -> None: ...

    def wait_app_ready(self, bundle_name: str, timeout_s: float = 15.0) -> bool: ...

    def process_state(self, bundle_name: str) -> ProcessStatus: ...

    def process_counters(self, bundle_name: str, *, identity_only: bool = False) -> ProcessCounters | None: ...

    def foreground_state(self, bundle_name: str) -> ForegroundState: ...

    def discover_common_events(self, bundle_name: str) -> list[str]: ...

    def dispatch_intent(self, spec: IntentCommandSpec) -> IntentDispatchResult: ...

    def dump_layout(self, *, fresh: bool = True) -> dict | None: ...

    def perform_input(self, action: InputAction) -> InputReceipt: ...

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
    ) -> StepObservation: ...

    def dismiss_system_dialog(
        self,
        target_bundle: str,
        *,
        allow_unknown_owner: bool = False,
        labels: tuple[str, ...] | None = None,
    ) -> tuple[int, int] | None: ...

    def capture_screenshot(self, output_path: Path | None = None) -> bytes: ...

    def list_crashes(
        self,
        bundle_name: str,
        *,
        baseline: RunBaseline | None = None,
        include_pending: bool = False,
    ) -> CrashCursorSnapshot: ...

    def read_crash_report(self, record_id: str, *, baseline: RunBaseline | None = None) -> str: ...

    def collect_new_crashes(
        self,
        bundle_name: str,
        known: set[str],
        *,
        baseline: RunBaseline | None = None,
        wait_s: float = 0.0,
        finalize_pending: bool = False,
    ) -> list[CrashInfo]: ...

    def list_native_crash_records(self, bundle_name: str) -> list[NativeCrashArchiveRow]: ...

    def read_native_crash_record(self, record_id: str) -> str: ...

    def read_hilog(
        self,
        pattern: str = "",
        *,
        since: RunBaseline | None = None,
        max_lines: int = 0,
    ) -> list[str]: ...

    def read_faultlog_publications(self) -> list[str]: ...

    def push_file(self, local_path: Path, remote_path: str, *, timeout_s: float = 120.0) -> None: ...

    def pull_file(
        self,
        remote_path: str,
        local_path: Path,
        *,
        compress: bool = False,
        timeout_s: float = 120.0,
    ) -> None: ...

    def bind_reverse_port(self, device_port: int, host_port: int) -> bool: ...

    def read_system_load(self) -> HostLoadReading: ...

    def execute_target_utility(self, command: str, *, timeout_s: float = 30.0) -> UtilityResult: ...

    def release(self) -> None: ...

    def __enter__(self) -> TestDeviceContract: ...

    def __exit__(self, *args: object) -> None: ...


@runtime_checkable
class CapabilityProviderContract(Protocol):
    @property
    def provider_name(self) -> str: ...

    @property
    def device_kind(self) -> DeviceKind: ...

    @property
    def concurrency_policy(self) -> SlotConcurrency: ...

    def acquire_device(self, *, ttl_s: int = 3600, timeout_s: float = 240.0) -> TestDeviceContract: ...

    def acquire_devices(self, count: int, *, ttl_s: int = 3600, timeout_s: float = 240.0) -> list[TestDeviceContract]: ...

    def release_device(self, device: TestDeviceContract) -> None: ...

    def run_on_devices(
        self,
        items: Sequence[T],
        worker_fn: Callable[[TestDeviceContract, T], R],
        *,
        count: int = 1,
        ttl_s: int = 3600,
        timeout_s: float = 240.0,
    ) -> list[tuple[T, R]]: ...

    def run_worker_slots(
        self,
        slot_count: int,
        slot_worker_fn: Callable[[TestDeviceContract, int], R],
        *,
        ttl_s: int = 3600,
        timeout_s: float = 240.0,
    ) -> list[R]: ...

    def close(self) -> None: ...
