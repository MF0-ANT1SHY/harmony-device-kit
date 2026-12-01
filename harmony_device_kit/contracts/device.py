from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Protocol, runtime_checkable

from harmony_device_kit.contracts.errors import (
    InvalidStateError,
    PreconditionError,
    UnsupportedCapabilityError,
)


class DeviceState(str, Enum):
    CREATED = "created"
    STARTING = "starting"
    READY = "ready"
    FAILED = "failed"
    RELEASED = "released"


VALID_DEVICE_TRANSITIONS: dict[DeviceState, frozenset[DeviceState]] = {
    DeviceState.CREATED: frozenset({DeviceState.STARTING, DeviceState.READY, DeviceState.FAILED, DeviceState.RELEASED}),
    DeviceState.STARTING: frozenset({DeviceState.READY, DeviceState.FAILED, DeviceState.RELEASED}),
    DeviceState.READY: frozenset({DeviceState.FAILED, DeviceState.RELEASED}),
    DeviceState.FAILED: frozenset({DeviceState.RELEASED}),
    DeviceState.RELEASED: frozenset(),
}


def require_device_state(
    actual: DeviceState,
    allowed: tuple[DeviceState, ...],
    operation: str,
) -> None:
    if actual not in allowed:
        raise InvalidStateError(operation, actual.value, tuple(s.value for s in allowed))


class DeviceKind(str, Enum):
    REAL = "real"
    VIRTUAL_GENERAL = "virtual_general"
    VIRTUAL_ASCEND = "virtual_ascend"


class DeviceFeature(str, Enum):
    SHELL = "shell"
    INSTALL_PACKAGE = "install_package"
    FILE_TRANSFER = "file_transfer"
    REVERSE_PORT = "reverse_port"
    SCREENSHOT = "screenshot"
    HOST_SCREENSHOT = "host_screenshot"
    FAULTLOGGER_DIR = "faultlogger_dir"
    FAULTLOG_TEMP_DIR = "faultlog_temp_dir"
    HILOG = "hilog"
    HW_PMU = "hw_pmu"
    PROC_COUNTERS = "proc_counters"
    UINPUT = "uinput"
    KERNEL_UPROBES = "kernel_uprobes"


class ConcurrencyPolicy(str, Enum):
    EXCLUSIVE_DEVICE_LEASE = "exclusive_device_lease"


class DeviceOwnership(str, Enum):
    CALLER_RELEASE = "caller_release"


@dataclass(frozen=True)
class DeviceTimeouts:
    acquire_s: float = 240.0
    shell_s: float = 30.0
    install_s: float = 300.0
    transfer_s: float = 120.0
    screenshot_s: float = 30.0
    wake_s: float = 25.0
    release_s: float = 45.0


@dataclass(frozen=True)
class DeviceContractConstraints:
    no_implicit_retry: bool = True
    no_implicit_reconnect: bool = True
    no_implicit_restart: bool = True
    preserve_original_error_on_cleanup: bool = True
    explicit_unsupported_error: bool = True
    forbid_address_leak_to_tools: bool = True


DEVICE_CONTRACT_CONSTRAINTS = DeviceContractConstraints()


@dataclass(frozen=True)
class DeviceCapabilities:
    device_kind: DeviceKind
    features: frozenset[DeviceFeature] = field(default_factory=frozenset)
    faultlog_dirs: tuple[str, ...] = ()
    screen_size: tuple[int, int] = (1080, 2340)

    def supports(self, feature: DeviceFeature | str) -> bool:
        key = feature if isinstance(feature, DeviceFeature) else DeviceFeature(feature)
        return key in self.features

    def require(self, feature: DeviceFeature | str, operation: str) -> None:
        key = feature if isinstance(feature, DeviceFeature) else DeviceFeature(feature)
        if key not in self.features:
            raise UnsupportedCapabilityError(key.value, operation)


@dataclass(frozen=True)
class ShellResult:
    exit_code: int
    output: str


@dataclass(frozen=True)
class InstallResult:
    installed: bool
    output: str


def require_non_empty(value: str, name: str, operation: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PreconditionError(operation, f"{name} must be non-empty")
    return value


def require_positive_timeout(timeout_s: float, operation: str) -> float:
    if timeout_s <= 0:
        raise PreconditionError(operation, f"timeout_s must be positive, got {timeout_s}")
    return float(timeout_s)


def require_port(port: int, name: str, operation: str) -> int:
    if type(port) is not int or not (1 <= port <= 65535):
        raise PreconditionError(operation, f"{name} must be in 1..65535, got {port!r}")
    return port


@runtime_checkable
class ManagedDevice(Protocol):
    @property
    def handle_id(self) -> str: ...

    @property
    def state(self) -> DeviceState: ...

    def capabilities(self, refresh: bool = False) -> DeviceCapabilities: ...

    def exec_shell(self, command: str, *, timeout_s: float = 30.0) -> ShellResult: ...

    def install_package(self, local_path: Path, *, timeout_s: float = 300.0) -> InstallResult: ...

    def push_file(self, local_path: Path, remote_path: str, *, timeout_s: float = 120.0) -> None: ...

    def pull_file(
        self,
        remote_path: str,
        local_path: Path,
        *,
        compress: bool = False,
        timeout_s: float = 120.0,
    ) -> None: ...

    def bind_reverse_port(
        self,
        device_port: int,
        host_port: int,
        *,
        timeout_s: float = 30.0,
    ) -> bool: ...

    def capture_screenshot(
        self,
        local_path: Path | None = None,
        *,
        timeout_s: float = 30.0,
    ) -> bytes: ...

    def wake_and_unlock(self, *, timeout_s: float = 25.0) -> None: ...

    def release(self) -> None: ...

    def __enter__(self) -> ManagedDevice: ...

    def __exit__(self, *args: object) -> None: ...


@runtime_checkable
class DeviceProvider(Protocol):
    @property
    def provider_name(self) -> str: ...

    @property
    def device_kind(self) -> DeviceKind: ...

    @property
    def concurrency_policy(self) -> ConcurrencyPolicy: ...

    @property
    def ownership(self) -> DeviceOwnership: ...

    def acquire(
        self,
        count: int = 1,
        *,
        ttl_s: int = 3600,
        timeout_s: float = 240.0,
    ) -> list[ManagedDevice]: ...

    def release(self, device: ManagedDevice) -> None: ...

    def close(self) -> None: ...
