"""Unit tests for harmony-device-kit (emulators + real devices)."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

from harmony_device_kit.crash import parse_harmony_crash
from harmony_device_kit.device import HarmonyDevice, filter_hilog_crash_lines, is_tcp_target
from harmony_device_kit.hap import extract_abc_ascii_strings, inspect_hap, iter_abc_strings
from harmony_device_kit.layout import (
    find_system_dismiss_center,
    iter_layout_nodes,
    layout_contains_bundle,
    parse_bounds,
)
from harmony_device_kit.pool import DeviceLease, DevicePool


def test_is_tcp_target_distinguishes_emulator_vs_usb_serial() -> None:
    assert is_tcp_target("127.0.0.1:19500") is True
    assert is_tcp_target("192.168.1.5:5555") is True
    assert is_tcp_target("FMR0224A12000123") is False
    assert is_tcp_target("2LQ0224912000456") is False


def test_filter_hilog_crash_lines_exact_tag_and_timestamp() -> None:
    raw = "\n".join([
        "11-28 01:00:00.100 100 100 E C01300/com.example.app/AppKit: Error name:TypeError",
        "11-28 02:00:00.200 200 200 E C01300/com.example.app.beta/AppKit: Error name:RangeError",
        "11-28 02:00:00.300 200 200 E C01300/com.other/AppKit: mentions com.example.app/AppKit",
        "11-28 02:00:00.400 200-200 E C01300/com.example.app/AppKit: Error name:TypeError",
        "11-28 02:00:00.401 200-200 E C01300/com.example.app/AppKit: at triggerCrash (entry/src/main/ets/pages/Index.ets:42:5)",
    ])
    out = filter_hilog_crash_lines(raw, "com.example.app", start_ts="11-28 02:00:00.000")
    assert "Error name:TypeError" in out
    assert "triggerCrash" in out
    assert "RangeError" not in out
    assert "mentions" not in out


def test_crash_parser_formats() -> None:
    obs = parse_harmony_crash(
        "Module name: com.molebench.alipay\n"
        "Error name: RangeError\n"
        "Error message: Invalid array length\n"
        "Stacktrace:\n"
        "    at submitOrder (entry/src/main/ets/pages/PayPage.ets:88:12)\n"
        "    at otherFunc (Other.ets:10:1)\n"
    )
    assert obs is not None
    assert obs.bundle_name == "com.molebench.alipay"
    assert obs.error_name == "RangeError"
    assert obs.error_message == "Invalid array length"
    assert obs.top_frame == "submitOrder (entry/src/main/ets/pages/PayPage.ets:88:12)"
    assert len(obs.stack_frames) == 2
    # The kit exposes format facts only; match policy is not part of the package.
    import harmony_device_kit.crash as crash_mod
    assert not hasattr(crash_mod, "match_expected_crash")
    assert not hasattr(crash_mod, "MATCH_QUALITY_RANK")


def test_faultlog_exact_bundle_boundary() -> None:
    assert HarmonyDevice._matches_bundle_faultlog("jscrash-com.example.app-20261128.log", "com.example.app") is True
    assert HarmonyDevice._matches_bundle_faultlog("jscrash-com.example.app.beta-20261128.log", "com.example.app") is False


def test_layout_helpers_prune_foreign_and_find_system_dialog() -> None:
    layout = {
        "attributes": {"type": "root", "bundleName": ""},
        "children": [
            {
                "attributes": {"type": "WindowScene", "bundleName": "com.example.app"},
                "children": [
                    {"attributes": {"type": "Button", "text": "Go", "bounds": "[10,20][110,60]"}}
                ],
            },
            {
                "attributes": {"type": "WindowScene", "bundleName": "com.ohos.permissionmanager"},
                "children": [
                    {"attributes": {"type": "Button", "text": "允许", "bounds": "[200,400][400,500]"}}
                ],
            },
        ],
    }
    assert layout_contains_bundle(layout, "com.example.app") is True
    assert layout_contains_bundle(layout, "com.other.app") is False
    nodes = list(iter_layout_nodes(layout, target_bundle="com.example.app"))
    texts = [n.get("attributes", {}).get("text", "") for n, _ in nodes]
    assert "Go" in texts
    assert "允许" not in texts
    assert find_system_dismiss_center(layout, "com.example.app") == (300, 450)
    assert parse_bounds("[10,20][110,60]") == (10, 20, 110, 60)


def test_panda_abc_mutf8_length_prefix_and_hap_inspect(tmp_path: Path) -> None:
    def _panda_str(s: str) -> bytes:
        b = s.encode("ascii")
        return bytes([(len(b) << 1) | 1]) + b + b"\x00"

    raw_abc = b"\x00\x00" + _panda_str("VIP_2026") + b"\x00" + _panda_str("HarmonyOS") + b"\x00"
    extracted = extract_abc_ascii_strings(raw_abc)
    assert "VIP_2026" in extracted
    assert "HarmonyOS" in extracted

    hap = tmp_path / "demo.hap"
    with zipfile.ZipFile(hap, "w") as zf:
        zf.writestr(
            "module.json",
            json.dumps({"app": {"bundleName": "com.demo.app"}, "module": {"mainElement": "MainAbility"}}),
        )
        zf.writestr("resources/base/profile/main_pages.json", json.dumps({"src": ["pages/Index"]}))
        zf.writestr("ets/modules.abc", raw_abc)

    meta = inspect_hap(hap)
    assert meta.bundle_name == "com.demo.app"
    assert meta.ability_name == "MainAbility"
    assert meta.pages == ["pages/Index"]
    # Raw Panda records are exposed without any dictionary policy.
    assert "VIP_2026" in extracted
    assert list(iter_abc_strings(hap)) == extracted
    assert not hasattr(meta, "input_strings") and not hasattr(meta, "valid_texts")


def test_device_lease_mutual_exclusion(tmp_path: Path) -> None:
    l1 = DeviceLease("127.0.0.1:19500", lease_dir=tmp_path)
    l2 = DeviceLease("127.0.0.1:19500", lease_dir=tmp_path)
    assert l1.try_acquire() is True
    assert l2.try_acquire() is False
    l1.release()
    assert l2.try_acquire() is True
    l2.release()


def test_device_input_text_mixed_case_ime_chunking() -> None:
    cmds: list[str] = []

    class FakeDev(HarmonyDevice):
        def shell(self, shell_cmd: str, timeout: int = 30) -> tuple[int, str]:
            cmds.append(shell_cmd)
            return 0, ""

    dev = FakeDev(target="FMR0224A12000123", ssh_host=None)
    dev.input_text(100, 200, "VIP2026")
    assert len(cmds) == 1
    assert "uitest uiInput text VIP" in cmds[0]
    assert "uitest uiInput text 2026" in cmds[0]
    assert "aa force-stop com.huawei.hmos.inputmethod" in cmds[0]


def test_device_pool_map_parallel() -> None:
    class FakeDev(HarmonyDevice):
        def close(self) -> None:
            pass

    pool = DevicePool(
        targets=["dev1", "dev2"],
        device_factory=lambda t: FakeDev(target=t),
    )
    res = pool.map_parallel([1, 2, 3, 4], lambda d, x: (d.target, x * 2))
    assert sorted(v for _, (_, v) in res) == [2, 4, 6, 8]
