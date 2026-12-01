from __future__ import annotations

import ast
import json
import re
from pathlib import Path

import pytest

from harmony_device_kit import (
    ENV_DEVICE_CONFIG,
    CapabilityName,
    CapabilityProviderContract,
    ContractError,
    ContractErrorCode,
    DeviceCapabilities,
    DeviceFeature,
    DeviceKind,
    DeviceProvider,
    DeviceState,
    ForegroundState,
    HarmonyKitDevice,
    HarmonyKitProvider,
    InputAction,
    InputKind,
    IntentCommandSpec,
    InvalidStateError,
    ManagedDevice,
    OperationFailedError,
    OperationTimeoutError,
    PreconditionError,
    SessionState,
    ShellResult,
    UnknownOutcomeError,
    UnsupportedCapabilityError,
    load_capability_provider,
)
from harmony_device_kit.contracts import capability as capability_contract
from harmony_device_kit.faultlog import FAULTLOG_TEMP_DIR


class _ContractMockDevice:
    def __init__(
        self,
        handle_id: str = "mock-0",
        *,
        kind: DeviceKind = DeviceKind.VIRTUAL_GENERAL,
        features: frozenset[DeviceFeature] | None = None,
        fail_on_release: bool = False,
        fail_shell_with: Exception | None = None,
    ) -> None:
        self.handle_id = handle_id
        self.state = DeviceState.READY
        self.kind = kind
        self._caps = DeviceCapabilities(
            device_kind=kind,
            features=features if features is not None else frozenset(
                {
                    DeviceFeature.SHELL,
                    DeviceFeature.INSTALL_PACKAGE,
                    DeviceFeature.FILE_TRANSFER,
                    DeviceFeature.REVERSE_PORT,
                    DeviceFeature.SCREENSHOT,
                    DeviceFeature.FAULTLOG_TEMP_DIR,
                    DeviceFeature.HILOG,
                    DeviceFeature.PROC_COUNTERS,
                }
            ),
            faultlog_dirs=(FAULTLOG_TEMP_DIR,),
            screen_size=(1200, 2600),
        )
        self.commands: list[str] = []
        self.fail_on_release = fail_on_release
        self.fail_shell_with = fail_shell_with
        self.installs: list[tuple[Path, float]] = []
        self.pushed: list[tuple[Path, str]] = []
        self.pulled: list[tuple[str, Path]] = []

    def capabilities(self, refresh: bool = False) -> DeviceCapabilities:
        return self._caps

    def exec_shell(self, command: str, *, timeout_s: float = 30.0) -> ShellResult:
        self.commands.append(command)
        if self.fail_shell_with is not None:
            raise self.fail_shell_with
        if "echo __HDK_READY__" in command:
            return ShellResult(0, "__HDK_READY__")
        if "bm dump -a" in command:
            return ShellResult(0, "com.example.app\noh.test\n")
        if "date '+%Y-%m-%d %H:%M:%S" in command:
            return ShellResult(0, "2026-12-01 18:30:00 +0800\n")
        if "bm dump -n" in command:
            return ShellResult(
                0,
                "com.example.app:\n"
                + json.dumps(
                    {
                        "mainEntry": "entry",
                        "applicationInfo": {"uid": 20010042, "entryModuleName": "entry"},
                        "hapModuleInfos": [
                            {
                                "moduleName": "entry",
                                "hapPath": "/data/app/el1/bundle/public/com.example.app/entry.hap",
                                "abilityInfos": [{"name": "EntryAbility"}],
                            }
                        ],
                    }
                ),
            )
        if "sha256sum" in command:
            return ShellResult(0, ("a" * 64) + "  /data/app/el1/bundle/public/com.example.app/entry.hap\n")
        if "cat /proc/loadavg" in command:
            return ShellResult(0, "1.25 0.95 0.70 2/300 456\n---\n1234.56 4000.00\n")
        if "cem dump" in command:
            return ShellResult(0, "BundleName: com.example.app\nEvents: [custom.event.REFRESH]\n")
        if "__HDK_LAYOUT_BEGIN__" in command:
            layout_json = json.dumps(
                {
                    "attributes": {"bundleName": "com.example.app", "pagePath": "pages/Index", "bounds": "[0,0][1200,2600]"},
                    "children": [],
                }
            )
            return ShellResult(
                0,
                f"__HDK_ACT_RC__=0\n"
                f"__PROC__|2222|com.example.app|2222 (app) S 1 1 1 0 -1 4194304 0 0 0 0 15 5 0 0 20 0 1 0 50000 0 0\n"
                f"__MEM__|2222|Pss: 4096 kB|\n"
                f"Focus window: com.example.app\n"
                f"__HDK_LAYOUT_BEGIN__\n{layout_json}\n__HDK_LAYOUT_END__\n",
            )
        if "__PROC__" in command:
            return ShellResult(
                0,
                "__PROC__|2222|com.example.app|2222 (app) S 1 1 1 0 -1 4194304 0 0 0 0 15 5 0 0 20 0 1 0 50000 0 0\n"
                "__MEM__|2222|Pss: 4096 kB|\n",
            )
        if "hidumper -s WindowManagerService" in command:
            return ShellResult(0, "Focus window: com.example.app\n")
        if "aa start" in command:
            return ShellResult(0, "start ability successfully.")
        if "cem publish" in command:
            return ShellResult(0, "publish common event successfully.")
        return ShellResult(0, "")

    def install_package(self, local_path: Path, *, timeout_s: float = 300.0):
        from harmony_device_kit import InstallResult

        self.installs.append((local_path, timeout_s))
        return InstallResult(installed=True, output="install bundle successfully.")

    def push_file(self, local_path: Path, remote_path: str, *, timeout_s: float = 120.0) -> None:
        self.pushed.append((local_path, remote_path))

    def pull_file(self, remote_path: str, local_path: Path, *, compress: bool = False, timeout_s: float = 120.0) -> None:
        self.pulled.append((remote_path, local_path))

    def bind_reverse_port(self, device_port: int, host_port: int, *, timeout_s: float = 30.0) -> bool:
        return True

    def capture_screenshot(self, local_path: Path | None = None, *, timeout_s: float = 30.0) -> bytes:
        data = b"\x89PNG\r\n\x1a\n"
        if local_path is not None:
            local_path.write_bytes(data)
        return data

    def wake_and_unlock(self, *, timeout_s: float = 25.0) -> None:
        return None

    def release(self) -> None:
        self.state = DeviceState.RELEASED
        if self.fail_on_release:
            raise OperationFailedError("release", "simulated cleanup error")

    def __enter__(self):
        return self

    def __exit__(self, *args: object) -> None:
        self.release()


class _FakeProvider:
    def __init__(self, options: dict | None = None) -> None:
        self.options = options or {}
        self.provider_name = str(self.options.get("name", "fake-ep"))
        self.device_kind = DeviceKind.VIRTUAL_ASCEND
        self.concurrency_policy = "exclusive_device_lease"
        self.ownership = "caller_release"
        self.acquire_calls: list[int] = []
        self.closed = False

    def acquire(self, count: int = 1, *, ttl_s: int = 3600, timeout_s: float = 240.0):
        self.acquire_calls.append(count)
        return [_ContractMockDevice(f"fake-{i}", kind=self.device_kind) for i in range(count)]

    def release(self, device: ManagedDevice) -> None:
        device.release()

    def close(self) -> None:
        self.closed = True


def test_protocols_and_end_to_end_kit_operations(tmp_path: Path):
    dev = _ContractMockDevice()
    assert isinstance(dev, ManagedDevice)
    kit = HarmonyKitDevice(dev)
    assert isinstance(kit, capability_contract.TestDeviceContract)

    assert kit.is_ready()
    assert kit.ability_service_ready()
    caps = kit.capabilities()
    assert caps.screen_size == (1200, 2600)
    assert kit.supports(CapabilityName.LAYOUT)
    assert not kit.supports(CapabilityName.HW_PMU)
    assert not kit.supports(CapabilityName.KERNEL_UPROBES)

    info = kit.query_bundle_info("com.example.app", include_hashes=True)
    assert info is not None
    assert info.uid == 20010042
    assert info.entry_module == "entry"
    assert info.abilities == ("EntryAbility",)
    assert info.modules[0].sha256 == "a" * 64

    baseline = kit.clean_app_state("com.example.app")
    assert baseline.bundle_name == "com.example.app"
    assert kit.start_ability("com.example.app", "EntryAbility").started
    assert kit.foreground_state("com.example.app") == ForegroundState.FOREGROUND

    counters = kit.process_counters("com.example.app")
    assert counters is not None
    assert counters.pid == 2222
    assert counters.cpu_ns == 200_000_000
    assert counters.pss_bytes == 4096 * 1024

    step = kit.observe_step(
        "com.example.app",
        action=InputAction(kind=InputKind.CLICK, x=100, y=200),
        collect_perf=True,
        collect_crashes=False,
        dump_layout=True,
    )
    assert step.alive is True
    assert step.action_acknowledged is True
    assert step.foreground == ForegroundState.FOREGROUND
    assert step.cpu_ns == 200_000_000
    assert step.pss_bytes == 4096 * 1024
    assert step.layout is not None

    ev = kit.discover_common_events("com.example.app")
    assert ev == ["custom.event.REFRESH"]
    intent_res = kit.dispatch_intent(
        IntentCommandSpec(kind="common_event", event_name="custom.event.REFRESH", ordered=True)
    )
    assert intent_res.acknowledged

    hap_file = tmp_path / "dummy.hap"
    hap_file.write_bytes(b"zip")
    assert kit.install_package(hap_file).installed
    kit.push_file(hap_file, "/data/local/tmp/dummy.hap")
    assert dev.pushed == [(hap_file, "/data/local/tmp/dummy.hap")]
    kit.pull_file("/data/local/tmp/dummy.hap", tmp_path / "out.hap")
    assert kit.bind_reverse_port(8080, 18080)
    assert kit.capture_screenshot(tmp_path / "screen.png").startswith(b"\x89PNG")

    load = kit.read_system_load()
    assert load.loadavg_1_5_15 == (1.25, 0.95, 0.7)
    assert load.uptime_s == 1234.56


def test_install_package_forwards_module_directory(tmp_path: Path):
    dev = _ContractMockDevice()
    kit = HarmonyKitDevice(dev)
    (tmp_path / "entry.hap").touch()
    (tmp_path / "shared.hsp").touch()

    with pytest.raises(PreconditionError):
        kit.install_package(tmp_path / "missing")
    assert kit.install_package(tmp_path, timeout_s=42).installed
    assert dev.installs == [(tmp_path, 42)]


def test_read_hilog_tail_requests_latest_lines(monkeypatch):
    dev = _ContractMockDevice()
    kit = HarmonyKitDevice(dev)

    def tail(command: str, *, timeout_s: float):
        assert command == "hilog -z 2"
        return ShellResult(0, "older\n12-01 12:00:00.00  10  10 E app: message [CODE: -31]")

    monkeypatch.setattr(dev, "exec_shell", tail)
    assert kit.read_hilog(max_lines=2) == ["older", "12-01 12:00:00.00  10  10 E app: message [CODE: -31]"]


@pytest.mark.parametrize("result", [
    ShellResult(1, "invalid command"),
    ShellResult(0, "Mutlti commands can't be used in combination [CODE: -31]"),
])
def test_read_hilog_reports_device_error(monkeypatch, result):
    dev = _ContractMockDevice()
    kit = HarmonyKitDevice(dev)
    monkeypatch.setattr(dev, "exec_shell", lambda *a, **kw: result)

    with pytest.raises(OperationFailedError) as err:
        kit.read_hilog(max_lines=5)
    assert err.value.output == result.output


def test_negative_error_paths_no_retries_and_cleanup_error_preservation():
    dev_no_pmu = _ContractMockDevice()
    kit_no_pmu = HarmonyKitDevice(dev_no_pmu)
    with pytest.raises(UnsupportedCapabilityError) as err_pmu:
        kit_no_pmu.execute_target_utility("hiperf stat -p 123")
    assert err_pmu.value.code == ContractErrorCode.UNSUPPORTED_CAPABILITY

    with pytest.raises(UnsupportedCapabilityError):
        kit_no_pmu.perform_input(InputAction(kind=InputKind.RAW_EVENTS, raw_events=({"kind": "touch_click", "x": 1, "y": 2},)))

    dev_timeout = _ContractMockDevice(fail_shell_with=OperationTimeoutError("exec_shell", 2.0, "timed out"))
    kit_timeout = HarmonyKitDevice(dev_timeout)
    with pytest.raises(OperationTimeoutError) as err_to:
        kit_timeout.dump_layout()
    assert err_to.value.code == ContractErrorCode.TIMEOUT
    assert len(dev_timeout.commands) == 1

    dev_unknown = _ContractMockDevice(fail_shell_with=UnknownOutcomeError("exec_shell", "ambiguous termination"))
    kit_unknown = HarmonyKitDevice(dev_unknown)
    with pytest.raises(UnknownOutcomeError):
        kit_unknown.force_stop("com.example.app")
    assert len(dev_unknown.commands) == 1

    dev_broken_with_bad_cleanup = _ContractMockDevice(
        fail_shell_with=OperationTimeoutError("exec_shell", 1.0, "boom"),
        fail_on_release=True,
    )
    kit_broken = HarmonyKitDevice(dev_broken_with_bad_cleanup)
    with pytest.raises(OperationTimeoutError) as err_ctx:
        with kit_broken:
            kit_broken.dump_layout()
    assert err_ctx.value.code == ContractErrorCode.TIMEOUT
    assert isinstance(err_ctx.value.cleanup_error, OperationFailedError)

    kit_broken.release()
    with pytest.raises(InvalidStateError):
        kit_broken.dump_layout()


def test_provider_loader_and_worker_slots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    cfg = tmp_path / "devices.json"
    cfg.write_text(
        json.dumps(
            {
                "default_target": "ascend-main",
                "targets": {
                    "ascend-main": {
                        "provider": f"{_FakeProvider.__module__}:{_FakeProvider.__name__}",
                        "options": {"name": "cfg-ascend"},
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv(ENV_DEVICE_CONFIG, str(cfg))

    with load_capability_provider() as provider:
        assert isinstance(provider, CapabilityProviderContract)
        assert isinstance(provider._device_provider, DeviceProvider)
        assert provider.provider_name == "cfg-ascend"
        assert provider.device_kind == DeviceKind.VIRTUAL_ASCEND
        out = provider.run_worker_slots(2, lambda d, idx: (d.handle_id, idx))
        assert out == [("fake-0", 0), ("fake-1", 1)]

    with pytest.raises(PreconditionError):
        load_capability_provider("nonexistent-target")


def test_kit_provider_slot_failure_preserves_original_error():
    provider = _FakeProvider()
    kit_prov = HarmonyKitProvider(provider)
    with pytest.raises(ContractError) as exc:
        kit_prov.run_worker_slots(
            1,
            lambda d, i: (_ for _ in ()).throw(OperationFailedError("worker", "primary worker crash")),
        )
    assert exc.value.code == ContractErrorCode.OPERATION_FAILED
    assert provider.acquire_calls == [1]


def test_package_boundary_cleanliness_and_zero_comments():
    import io
    import tokenize

    pkg_dir = Path(__file__).resolve().parent.parent / "harmony_device_kit"
    tests_dir = Path(__file__).resolve().parent
    forbidden_modules = {"subprocess", "hmos_fleet", "hmos_real_device", "requests", "urllib", "socket"}
    banned_terms = re.compile(
        r"\b("
        + "|".join(
            [
                "f" + "uzz\\w*",
                "ahaf" + "uzz\\w*",
                "r" + "ooted",
                "p" + "rivileged",
                "a" + "dversarial",
                "t" + "aint\\w*",
                "b" + "ypass\\w*",
                "e" + "xploit\\w*",
            ]
        )
        + r")\b",
        re.IGNORECASE,
    )

    for py_path in sorted(list(pkg_dir.rglob("*.py")) + list(tests_dir.rglob("*.py"))):
        src = py_path.read_text(encoding="utf-8")
        tokens = list(tokenize.generate_tokens(io.StringIO(src).readline))
        comments = [tok for tok in tokens if tok.type == tokenize.COMMENT]
        assert not comments, f"comment tokens found in {py_path}: {comments[:3]}"
        if py_path != Path(__file__).resolve():
            assert banned_terms.search(src) is None, f"disallowed term found in {py_path}"
        tree = ast.parse(src, filename=str(py_path))
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                assert ast.get_docstring(node) is None, f"docstring found in {py_path}"
            if py_path.is_relative_to(pkg_dir):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top_mod = alias.name.split(".", 1)[0]
                        assert top_mod not in forbidden_modules, f"forbidden import {top_mod} in {py_path}"
                        if py_path.parent.name == "contracts":
                            assert "harmony_device_kit.kit" not in alias.name
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top_mod = node.module.split(".", 1)[0]
                    assert top_mod not in forbidden_modules, f"forbidden import {top_mod} in {py_path}"
                    if py_path.parent.name == "contracts":
                        assert "harmony_device_kit.kit" not in node.module
