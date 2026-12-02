"""In-memory transport. Script exact shell commands; never execute them locally."""
from pathlib import Path
from typing import Callable, Mapping
from uuid import uuid4

from .errors import OperationFailedError, PreconditionError
from .transport import (
    DeviceCapabilities, DeviceFeature, DeviceKind, DeviceState, InstallResult,
    ManagedDevice, ShellResult, require_device_state, require_non_empty,
    require_port, require_positive_timeout,
)


class FakeDevice:
    def __init__(self, responses: Mapping[str, ShellResult | Exception] | None = None,
                 *, capabilities: DeviceCapabilities | None = None,
                 shell_handler: Callable[[str], ShellResult] | None = None,
                 screenshot_bytes: bytes = b"fake screenshot"):
        self.handle_id = str(uuid4())
        self.state = DeviceState.READY
        self._caps = capabilities or DeviceCapabilities(DeviceKind.REAL, frozenset(DeviceFeature))
        self.responses = dict(responses or {})
        self.shell_handler = shell_handler
        self.commands: list[str] = []
        self.files: dict[str, bytes] = {}
        self.ports: dict[int, int] = {}
        self.installed: set[Path] = set()
        self.screenshot_bytes = screenshot_bytes

    def capabilities(self, refresh: bool = False) -> DeviceCapabilities:
        require_device_state(self.state, (DeviceState.READY,), "capabilities")
        return self._caps

    def _check(self, feature: DeviceFeature, operation: str, timeout_s: float) -> None:
        self.capabilities().require(feature, operation)
        require_positive_timeout(timeout_s, operation)

    def shell(self, command: str, *, timeout_s: float = 30.0) -> ShellResult:
        self._check(DeviceFeature.SHELL, "shell", timeout_s)
        require_non_empty(command, "command", "shell")
        self.commands.append(command)
        if command not in self.responses:
            if self.shell_handler is not None:
                return self.shell_handler(command)
            raise OperationFailedError("shell", f"unscripted command: {command}")
        response = self.responses[command]
        if isinstance(response, Exception):
            raise response
        return response

    def install(self, local_path: Path, *, timeout_s: float = 300.0) -> InstallResult:
        self._check(DeviceFeature.INSTALL_PACKAGE, "install", timeout_s)
        if not local_path.is_file() and not (local_path.is_dir() and any(local_path.glob("*.hap"))):
            raise PreconditionError("install", "expected a HAP file or module directory")
        self.installed.add(local_path)
        return InstallResult(True, "installed")

    def push(self, local_path: Path, remote_path: str, *, timeout_s: float = 120.0) -> None:
        self._check(DeviceFeature.FILE_TRANSFER, "push", timeout_s)
        require_non_empty(remote_path, "remote_path", "push")
        self.files[remote_path] = local_path.read_bytes()

    def pull(self, remote_path: str, local_path: Path, *, timeout_s: float = 120.0) -> None:
        self._check(DeviceFeature.FILE_TRANSFER, "pull", timeout_s)
        if remote_path not in self.files:
            raise OperationFailedError("pull", f"missing file: {remote_path}")
        local_path.write_bytes(self.files[remote_path])

    def screenshot(self, local_path: Path | None = None, *, timeout_s: float = 30.0) -> bytes:
        self._check(DeviceFeature.SCREENSHOT, "screenshot", timeout_s)
        if local_path is not None:
            local_path.write_bytes(self.screenshot_bytes)
        return self.screenshot_bytes

    def bind_reverse_port(self, device_port: int, host_port: int, *, timeout_s: float = 30.0) -> bool:
        self._check(DeviceFeature.REVERSE_PORT, "bind_reverse_port", timeout_s)
        require_port(device_port, "device_port", "bind_reverse_port")
        require_port(host_port, "host_port", "bind_reverse_port")
        self.ports[device_port] = host_port
        return True

    def release(self) -> None:
        self.state = DeviceState.RELEASED
        self.ports.clear()


class FakeProvider:
    def __init__(self, factory: Callable[[], FakeDevice] = FakeDevice):
        self.factory = factory

    def acquire(self, *, ttl_s: int = 3600, timeout_s: float = 240.0) -> FakeDevice:
        require_positive_timeout(ttl_s, "acquire")
        require_positive_timeout(timeout_s, "acquire")
        return self.factory()

    def release(self, device: ManagedDevice) -> None:
        device.release()
