from __future__ import annotations

from datetime import datetime
from pathlib import Path

from harmony_device_kit import (
    CrashInfo,
    DeviceCapabilities,
    DeviceFeature,
    DeviceKind,
    DeviceState,
    FaultEvidenceResult,
    HarmonyKitDevice,
    ShellResult,
    parse_appkit_hilog_crashes,
    parse_faultlog,
    verify_fault_evidence,
)
from harmony_device_kit.faultlog import (
    FAULTLOG_DIR,
    FAULTLOG_TEMP_DIR,
    is_actual_frame,
    normalize_stack_frame,
)


class _FakeFaultDevice:
    def __init__(self, responses: dict[str, ShellResult], *, faultlog_dirs: tuple[str, ...]) -> None:
        self.handle_id = "fake-fault-0"
        self.state = DeviceState.READY
        self._caps = DeviceCapabilities(
            device_kind=DeviceKind.VIRTUAL_GENERAL,
            features=frozenset(
                {
                    DeviceFeature.SHELL,
                    DeviceFeature.FAULTLOGGER_DIR,
                    DeviceFeature.FAULTLOG_TEMP_DIR,
                    DeviceFeature.HILOG,
                }
            ),
            faultlog_dirs=faultlog_dirs,
            screen_size=(1080, 2340),
        )
        self._responses = responses
        self.commands: list[str] = []

    def capabilities(self, refresh: bool = False) -> DeviceCapabilities:
        return self._caps

    def exec_shell(self, command: str, *, timeout_s: float = 30.0) -> ShellResult:
        self.commands.append(command)
        for key, res in sorted(self._responses.items(), key=lambda kv: -len(kv[0])):
            if key in command:
                return res
        return ShellResult(exit_code=0, output="")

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


def test_parse_faultlog_jscrash_cppcrash_and_caused_by():
    js_raw = (
        "Device info:emulator\n"
        "Timestamp:2026-12-01 10:00:00.000\n"
        "Module name:com.example.demo\n"
        "Pid:1234\n"
        "Reason:TypeError\n"
        "Error name:TypeError\n"
        "Error message:cannot read property 'x' of undefined\n"
        "\n"
        "Stacktrace:\n"
        "    at onClick (entry/src/main/ets/pages/Index.ets:42:5)\n"
        "    at anonymous (entry/src/main/ets/pages/Index.ets:10:1)\n"
        "\n"
        "Caused by:RangeError\n"
        "Error name:RangeError\n"
        "Error message:bad index\n"
        "Stacktrace:\n"
        "    at helper (entry/src/main/ets/utils/Calc.ets:8:3)\n"
    )
    parsed = parse_faultlog(js_raw, filename="jscrash-com.example.demo-20010010-20261201100000")
    assert parsed["fault_type"] == "jscrash"
    assert parsed["module"] == "com.example.demo"
    assert parsed["error_name"] == "TypeError"
    assert "onClick (entry/src/main/ets/pages/Index.ets:42:5)" in parsed["stacktrace"]
    assert "Caused by:RangeError" in parsed["stacktrace"]
    assert "helper (entry/src/main/ets/utils/Calc.ets:8:3)" in parsed["stacktrace"]

    cpp_raw = (
        "Module name:com.example.demo\n"
        "Pid:4321\n"
        "Reason:Signal:SIGSEGV(SEGV_MAPERR)@0x00000000\n"
        "Fault thread info:\n"
        "Tid:4321, Name:main\n"
        "#00 pc 0000000000012345 /system/lib64/libtest.so(DoWork+0x10)\n"
        "#01 pc 0000000000012400 /system/lib64/libtest.so(main+0x20)\n"
    )
    parsed_cpp = parse_faultlog(cpp_raw, filename="cppcrash-4321-1700000")
    assert parsed_cpp["fault_type"] == "cppcrash"
    assert parsed_cpp["error_name"] == "Signal:SIGSEGV(SEGV_MAPERR)"
    assert "#00 pc 0000000000012345" in parsed_cpp["stacktrace"]
    assert normalize_stack_frame("at foo (entry|pkg|1.0.0|src/main/ets/A.ts:12:3)") == "at foo (entry|pkg|1.0.0|src/main/ets/A.ts:12:3)"
    assert is_actual_frame("at foo (entry/A.ets:1:1)")
    assert is_actual_frame("#00 pc 00012345 /data/local/libfoo.so")
    assert not is_actual_frame("Caused by: TypeError")


def test_appkit_hilog_strict_exit_marker_closure_and_session_collection():
    raw_hilog = "\n".join(
        [
            "12-01 10:00:01.100  111  111 E C01300/com.example.demo/AppKit: com.example.demo is about to exit due to TypeError",
            "12-01 10:00:01.101  111  111 E C01300/com.example.demo/AppKit: Error name:TypeError",
            "12-01 10:00:01.102  111  111 E C01300/com.example.demo/AppKit: Error message:boom",
            "12-01 10:00:01.103  111  111 E C01300/com.example.demo/AppKit: Stacktrace:",
            "12-01 10:00:01.104  111  111 E C01300/com.example.demo/AppKit:     at run (entry/src/main/ets/pages/Index.ets:9:2)",
            "12-01 10:00:01.105  111  111 E C01300/com.example.demo/AppKit: HybridStack:",
            "12-01 10:00:02.100  222  222 E C01300/com.example.demo/AppKit: com.example.demo is about to exit due to Error",
        ]
    )
    closed_only = parse_appkit_hilog_crashes(raw_hilog, "com.example.demo", include_pending_headers=False)
    assert len(closed_only) == 1
    with_pending = parse_appkit_hilog_crashes(raw_hilog, "com.example.demo", include_pending_headers=True)
    assert len(with_pending) == 2

    k0, v0 = next(iter(closed_only.items()))
    ver_ok: FaultEvidenceResult = verify_fault_evidence(k0, v0, "com.example.demo")
    assert ver_ok.valid
    assert ver_ok.closed

    dev = _FakeFaultDevice(
        {
            "faultlog": ShellResult(
                0,
                f"__DIR__|faultlogger|{FAULTLOG_DIR}\n"
                "jscrash-com.example.demo-20010010-20261201100001\n"
                "jscrash-com.other.app-20010099-20261201095959\n"
                f"__DIR__|temp|{FAULTLOG_TEMP_DIR}\n"
                "__MATCH__|cppcrash-555-1700000\n"
                "__FOREIGN__|cppcrash-666-1700000\n",
            ),
            "hilog -x": ShellResult(0, raw_hilog),
            "jscrash-com.example.demo-20010010-20261201100001": ShellResult(
                0,
                "Module name:com.example.demo\nPid:111\nTimestamp:2026-12-01 10:00:01\n"
                "Error name:TypeError\nStacktrace:\n    at f (a.ets:1:1)\nHiLog:\n",
            ),
            "cppcrash-555-1700000": ShellResult(
                0,
                "Module name:com.example.demo\nPid:555\nReason:Signal:SIGABRT\n"
                "Fault thread info:\n#00 pc 00001234 /lib/libx.so\nRegisters:\n",
            ),
        },
        faultlog_dirs=(FAULTLOG_DIR, FAULTLOG_TEMP_DIR),
    )
    kit = HarmonyKitDevice(dev)
    snap = kit.list_crashes("com.example.demo")
    assert snap.records == (
        "jscrash-com.example.demo-20010010-20261201100001",
        "cppcrash-555-1700000",
        k0,
    )
    assert "jscrash-com.other.app-20010099-20261201095959" in snap.foreign_records
    assert "cppcrash-666-1700000" in snap.foreign_records

    collected = kit.collect_new_crashes("com.example.demo", set())
    assert len(collected) == 3
    assert all(isinstance(c, CrashInfo) for c in collected)
    collected_again = kit.collect_new_crashes(
        "com.example.demo",
        {c.faultlog for c in collected},
    )
    assert collected_again == []
