from __future__ import annotations

import threading
import time
import zipfile
from pathlib import Path

from harmony_device_kit import (
    DeviceCapabilities,
    DeviceFeature,
    DeviceKind,
    DeviceProvider,
    DeviceState,
    HarmonyKitDevice,
    HarmonyKitProvider,
    InputAction,
    InputKind,
    ShellResult,
    find_system_dismiss_center,
    inspect_hap,
    iter_abc_strings,
    list_abc_members,
    matches_bundle_faultlog,
    parse_harmony_crash,
    walk_layout,
)


class _StubManagedDevice:
    def __init__(self, handle_id: str) -> None:
        self.handle_id = handle_id
        self.state = DeviceState.READY
        self.commands: list[str] = []
        self._caps = DeviceCapabilities(
            device_kind=DeviceKind.VIRTUAL_GENERAL,
            features=frozenset({DeviceFeature.SHELL, DeviceFeature.UINPUT}),
        )

    def capabilities(self, refresh: bool = False) -> DeviceCapabilities:
        return self._caps

    def exec_shell(self, command: str, *, timeout_s: float = 30.0) -> ShellResult:
        self.commands.append(command)
        return ShellResult(exit_code=0, output="__HDK_ACT_RC__=0\n")

    def install_package(self, local_path: Path, *, timeout_s: float = 300.0):
        raise NotImplementedError

    def push_file(self, local_path: Path, remote_path: str, *, timeout_s: float = 120.0) -> None:
        raise NotImplementedError

    def pull_file(self, remote_path: str, local_path: Path, *, compress: bool = False, timeout_s: float = 120.0) -> None:
        raise NotImplementedError

    def bind_reverse_port(self, device_port: int, host_port: int, *, timeout_s: float = 30.0) -> bool:
        return True

    def capture_screenshot(self, local_path: Path | None = None, *, timeout_s: float = 30.0) -> bytes:
        return b""

    def wake_and_unlock(self, *, timeout_s: float = 25.0) -> None:
        return None

    def release(self) -> None:
        self.state = DeviceState.RELEASED

    def __enter__(self):
        return self

    def __exit__(self, *args: object) -> None:
        self.release()


class _StubDeviceProvider:
    def __init__(self, count: int) -> None:
        self.provider_name = "stub-provider"
        self.device_kind = DeviceKind.VIRTUAL_GENERAL
        self.concurrency_policy = "exclusive_device_lease"
        self.ownership = "caller_release"
        self._devices = [_StubManagedDevice(f"slot-{i}") for i in range(count)]
        self.released: list[str] = []

    def acquire(self, count: int = 1, *, ttl_s: int = 3600, timeout_s: float = 240.0):
        return self._devices[:count]

    def release(self, device: _StubManagedDevice) -> None:
        device.release()
        self.released.append(device.handle_id)

    def close(self) -> None:
        return None


def test_crash_parser_formats():
    js_raw = (
        "Module name:com.example.shop\n"
        "Pid:99\n"
        "Timestamp:2026-12-01 12:00:00.000\n"
        "Error name:TypeError\n"
        "Error message:null ref\n"
        "Stacktrace:\n"
        "    at buy (entry/src/main/ets/pages/Cart.ets:15:3)\n"
    )
    rec = parse_harmony_crash(js_raw, "com.example.shop")
    assert rec is not None
    assert rec.bundle_name == "com.example.shop"
    assert rec.error_name == "TypeError"
    assert len(rec.stack_frames) == 1
    assert "Cart.ets:15:3" in rec.top_frame


def test_faultlog_exact_bundle_boundary():
    assert matches_bundle_faultlog("jscrash-com.test.app-20010010-20261201100000", "com.test.app")
    assert not matches_bundle_faultlog("jscrash-com.test.app.ext-20010010-20261201100000", "com.test.app")
    assert not matches_bundle_faultlog("jscrash-com.test.app2-20010010-20261201100000", "com.test.app")


def test_layout_helpers_prune_foreign_and_find_system_dialog():
    layout = {
        "attributes": {"bundleName": "", "bounds": "[0,0][1080,2340]"},
        "children": [
            {
                "attributes": {"bundleName": "com.target.app", "bounds": "[0,0][1080,2340]"},
                "children": [
                    {"attributes": {"type": "Button", "text": "允许", "bounds": "[10,10][100,100]"}}
                ],
            },
            {
                "attributes": {"bundleName": "com.ohos.permissionmanager", "bounds": "[100,900][980,1400]"},
                "children": [
                    {"attributes": {"type": "Button", "text": "仅使用期间允许", "bounds": "[200,1200][800,1300]"}}
                ],
            },
        ],
    }
    target_nodes = list(walk_layout(layout, target_bundle="com.target.app"))
    assert all(n.effective_bundle in ("", "com.target.app") for n in target_nodes)
    center = find_system_dismiss_center(layout, "com.target.app")
    assert center == (500, 1250)


def _mutf8_prefix(length: int) -> bytes:
    return bytes([(length << 1) | 1])


def test_panda_abc_mutf8_length_prefix_and_hap_inspect(tmp_path: Path):
    hap_path = tmp_path / "sample.hap"
    s1 = b"MainAbility"
    s2 = b"pages/Home"
    abc_bytes = b"PANDA\x00\x00\x00" + _mutf8_prefix(len(s1)) + s1 + b"\x00" + _mutf8_prefix(len(s2)) + s2 + b"\x00"
    with zipfile.ZipFile(hap_path, "w") as zf:
        zf.writestr("module.json", '{"app":{"bundleName":"com.demo.app","versionName":"1.0"},"module":{"name":"entry","mainElement":"MainAbility","abilities":[{"name":"MainAbility","visible":true,"skills":[{"actions":["ohos.want.action.home"]}]}]}}')
        zf.writestr("ets/modules.abc", abc_bytes)

    meta = inspect_hap(hap_path)
    assert meta.bundle_name == "com.demo.app"
    assert meta.ability_name == "MainAbility"
    assert list_abc_members(hap_path) == ["ets/modules.abc"]
    strings = set(iter_abc_strings(hap_path))
    assert "MainAbility" in strings
    assert "pages/Home" in strings


def test_device_input_text_mixed_case_ime_chunking():
    dev = _StubManagedDevice("dev-1")
    kit = HarmonyKitDevice(dev)
    long_text = "AlphaBeta_" + ("xY" * 30)
    receipt = kit.perform_input(InputAction(kind=InputKind.CLEAR_AND_TEXT, x=300, y=500, text=long_text))
    assert receipt.acknowledged
    cmd = dev.commands[-1]
    assert "uitest uiInput click 300 500" in cmd
    assert "uitest uiInput keyEvent Combine 2072 2000" in cmd
    assert cmd.count("uitest uiInput inputText 300 500 ") == 2


def test_device_provider_run_on_devices_parallel_and_exclusive():
    stub_provider = _StubDeviceProvider(2)
    kit_provider = HarmonyKitProvider(stub_provider)
    active_per_dev: dict[str, int] = {}
    lock = threading.Lock()

    def _work(dev, item: int) -> tuple[str, int]:
        with lock:
            cur = active_per_dev.get(dev.handle_id, 0) + 1
            assert cur == 1
            active_per_dev[dev.handle_id] = cur
        time.sleep(0.02)
        with lock:
            active_per_dev[dev.handle_id] -= 1
        return dev.handle_id, item * 10

    results = kit_provider.run_on_devices([1, 2, 3, 4], _work, count=2)
    assert [item for item, _ in results] == [1, 2, 3, 4]
    assert [res[1] for _, res in results] == [10, 20, 30, 40]
    assert set(stub_provider.released) == {"slot-0", "slot-1"}


def test_device_input_key_single_and_multi_token_chord():
    import pytest
    from harmony_device_kit.contracts import PreconditionError

    dev = _StubManagedDevice("dev-key")
    kit = HarmonyKitDevice(dev)

    receipt_single = kit.perform_input(InputAction(kind=InputKind.KEY, key="2055"))
    assert receipt_single.acknowledged
    assert "uitest uiInput keyEvent 2055" in dev.commands[-1]

    receipt_chord = kit.perform_input(InputAction(kind=InputKind.KEY, key="2047 2062"))
    assert receipt_chord.acknowledged
    assert "uitest uiInput keyEvent 2047 2062" in dev.commands[-1]

    with pytest.raises(PreconditionError, match="key must be non-empty"):
        kit.perform_input(InputAction(kind=InputKind.KEY, key="   "))
