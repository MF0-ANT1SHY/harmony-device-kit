import shlex
from pathlib import Path
from uuid import uuid4

from .errors import PreconditionError
from .inputs import _build_ui_input_command, intent_command
from .models import InputAction, InputKind, IntentCommandSpec
from .transport import (
    DeviceCapabilities, DeviceFeature, InstallResult, ManagedDevice, ShellResult,
    require_non_empty,
)


class Device:
    """Map semantic operations to raw transport calls, without retries or parsing."""

    def __init__(self, transport: ManagedDevice):
        self._transport = transport

    def capabilities(self) -> DeviceCapabilities:
        return self._transport.capabilities()

    def shell(self, command: str, *, timeout_s: float = 30.0) -> ShellResult:
        return self._transport.shell(command, timeout_s=timeout_s)

    def install_package(self, path: Path, *, timeout_s: float = 300.0) -> InstallResult:
        return self._transport.install(path, timeout_s=timeout_s)

    def uninstall_package(self, bundle: str) -> ShellResult:
        self.capabilities().require(DeviceFeature.INSTALL_PACKAGE, "uninstall_package")
        require_non_empty(bundle, "bundle", "uninstall_package")
        return self.shell(shlex.join(["bm", "uninstall", "-n", bundle]))

    def start_ability(self, bundle: str, ability: str, module: str = "") -> ShellResult:
        require_non_empty(bundle, "bundle", "start_ability")
        require_non_empty(ability, "ability", "start_ability")
        return self.dispatch_intent(IntentCommandSpec("ability", bundle, ability, module))

    def force_stop(self, bundle: str) -> ShellResult:
        require_non_empty(bundle, "bundle", "force_stop")
        return self.shell(shlex.join(["aa", "force-stop", bundle]))

    def clear_app_data(self, bundle: str) -> ShellResult:
        require_non_empty(bundle, "bundle", "clear_app_data")
        return self.shell(shlex.join(["bm", "clean", "-n", bundle, "-d"]))

    def dispatch_intent(self, spec: IntentCommandSpec) -> ShellResult:
        return self.shell(intent_command(spec))

    def perform_input(self, action: InputAction) -> ShellResult:
        feature = DeviceFeature.UINPUT if action.kind == InputKind.RAW_EVENTS else DeviceFeature.UI
        self.capabilities().require(feature, "perform_input")
        return self.shell(_build_ui_input_command(action))

    def dump_layout(self) -> ShellResult:
        self.capabilities().require(DeviceFeature.UI, "dump_layout")
        path = f"/data/local/tmp/layout-{uuid4().hex}.json"
        return self.shell(f"uitest dumpLayout -p {path} >/dev/null && cat {path}; "
                          f"rc=$?; rm -f {path}; exit $rc")

    def capture_screenshot(self, path: Path | None = None) -> bytes:
        return self._transport.screenshot(path)

    def read_hilog(self, max_lines: int = 0) -> ShellResult:
        self.capabilities().require(DeviceFeature.HILOG, "read_hilog")
        if type(max_lines) is not int or max_lines < 0:
            raise PreconditionError("read_hilog", "max_lines must be a nonnegative integer")
        return self.shell(f"hilog -z {max_lines}" if max_lines else "hilog -x")

    def list_crash_files(self) -> ShellResult:
        self.capabilities().require(DeviceFeature.FAULTLOGGER_DIR, "list_crash_files")
        return self.shell("ls -1 /data/log/faultlog/faultlogger")

    def read_crash_file(self, name: str) -> ShellResult:
        self.capabilities().require(DeviceFeature.FAULTLOGGER_DIR, "read_crash_file")
        require_non_empty(name, "name", "read_crash_file")
        if "/" in name or name in {".", ".."} or "\x00" in name:
            raise PreconditionError("read_crash_file", "expected a file name")
        return self.shell(shlex.join(["cat", "/data/log/faultlog/faultlogger/" + name]))

    def dump_bundle(self, bundle: str) -> ShellResult:
        require_non_empty(bundle, "bundle", "dump_bundle")
        return self.shell(shlex.join(["bm", "dump", "-n", bundle]))

    def list_processes(self) -> ShellResult:
        return self.shell("ps -A")

    def dump_windows(self) -> ShellResult:
        return self.shell("hidumper -s WindowManagerService -a -a")

    def dump_common_events(self) -> ShellResult:
        return self.shell("cem dump")

    def push_file(self, path: Path, remote: str, *, timeout_s: float = 120.0) -> None:
        self._transport.push(path, remote, timeout_s=timeout_s)

    def pull_file(self, remote: str, path: Path, *, timeout_s: float = 120.0) -> None:
        self._transport.pull(remote, path, timeout_s=timeout_s)

    def bind_reverse_port(self, device_port: int, host_port: int) -> bool:
        return self._transport.bind_reverse_port(device_port, host_port)

    def wake_and_unlock(self) -> ShellResult:
        caps = self.capabilities()
        caps.require(DeviceFeature.UINPUT, "wake_and_unlock")
        width, height = caps.screen_size
        x = width // 2
        return self.shell(f"power-shell wakeup && uinput -T -m {x} {int(height * .8)} "
                          f"{x} {height // 4} 200")

    def device_clock(self) -> ShellResult:
        return self.shell("date '+%Y-%m-%d %H:%M:%S %z'")
