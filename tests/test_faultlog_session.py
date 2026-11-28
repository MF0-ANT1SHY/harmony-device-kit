"""Unit tests for merged OpenHarmony faultlog/AppKit-hilog parser and HarmonyTestDevice."""

from __future__ import annotations

from harmony_device_kit import (
    CrashInfo,
    HarmonyTestDevice,
    is_hilog_block_closed,
    parse_appkit_hilog_crashes,
    parse_faultlog,
)


def test_parse_faultlog_jscrash_cppcrash_and_caused_by() -> None:
    raw_js = (
        "Module name:com.example.app\n"
        "Pid:1234\n"
        "Error name:TypeError\n"
        "Error message:boom\n"
        "Stacktrace:\n"
        "    at fnA entry (entry/src/main/ets/pages/A.ets:10:5)\n"
        "Caused by:\n"
        "Error name:RangeError\n"
        "Error message:inner\n"
        "Stacktrace:\n"
        "    at fnB entry (entry/src/main/ets/pages/B.ets:20:3)\n"
        "========SubmitterStacktrace========\n"
        "    at submitter entry (entry/src/main/ets/pages/S.ets:1:1)\n"
    )
    p = parse_faultlog(raw_js, filename="jscrash-com.example.app-1234")
    assert p["fault_type"] == "jscrash"
    assert p["error_name"] == "TypeError"
    assert "fnA" in p["stacktrace"] and "fnB" in p["stacktrace"]
    assert "submitter" not in p["stacktrace"]
    ci = CrashInfo("com.example.app", p["error_name"], p["error_message"], p["stacktrace"], raw_js, "jscrash-1")
    assert ci.has_stack is True
    assert ci.signature().startswith("jscrash:TypeError\n")

    raw_cpp = (
        "Module name:com.example.app\n"
        "Reason:Signal:SIGSEGV(SEGV_MAPERR)@0x00000010\n"
        "Fault thread info:\n"
        "#00 pc 0000000000012340 /system/lib64/libfoo.so (bar+0x4)\n"
    )
    pc = parse_faultlog(raw_cpp, filename="cppcrash-com.example.app-5678")
    assert pc["fault_type"] == "cppcrash"
    assert pc["error_name"] == "Signal:SIGSEGV(SEGV_MAPERR)"
    cc = CrashInfo("com.example.app", pc["error_name"], "", pc["stacktrace"], raw_cpp, "cppcrash-1", fault_type="cppcrash")
    assert cc.has_stack is True


def test_appkit_hilog_strict_exit_marker_closure_and_session_collection() -> None:
    fatal_lines = [
        "11-28 15:42:33.829 12419 12419 E C01317/com.demo/AppKit: com.demo is about to exit due to RuntimeError",
        "11-28 15:42:33.829 12419 12419 E C01317/com.demo/AppKit: Error name:TypeError",
        "11-28 15:42:33.829 12419 12419 E C01317/com.demo/AppKit: Error message:boom",
        "11-28 15:42:33.829 12419 12419 E C01317/com.demo/AppKit: Stacktrace:",
        "11-28 15:42:33.829 12419 12419 E C01317/com.demo/AppKit:     at crashFn entry (entry/src/main/ets/A.ets:11:13)",
        "11-28 15:42:33.829 12419 12419 E C01317/com.demo/AppKit: HybridStack:",
    ]
    # Handled error without exit marker is ignored
    assert parse_appkit_hilog_crashes("\n".join(fatal_lines[1:]), "com.demo") == {}

    class _MockTestDevice(HarmonyTestDevice):
        def __init__(self):
            super().__init__(target="mock:0", hdc_bin="hdc")
            self.hilog_out = ""

        def shell(self, shell_cmd: str, timeout: float = 30.0, allow_retry: bool = True) -> tuple[int, str]:
            if "__APE_NO_FAULTDIR__" in shell_cmd:
                return 0, "__APE_NO_FAULTDIR__\n"
            if "hilog -x -L E -T AppKit" in shell_cmd:
                return 0, self.hilog_out
            return 0, ""

    dev = _MockTestDevice()
    # Pre-run marker-only header is baselined
    dev.hilog_out = fatal_lines[0]
    known = set(dev.list_fatal_faultlogs("com.demo", strict=True))
    assert len(known) == 1
    dev.hilog_out = "\n".join(fatal_lines)
    assert dev.collect_new_crashes("com.demo", known, wait_s=0.1) == []

    # Fresh crash confirms once closed & stable
    fresh = [ln.replace("12419", "12999").replace("15:42:33.829", "15:43:00.100") for ln in fatal_lines]
    dev.hilog_out = "\n".join(fresh)
    crashes = dev.collect_new_crashes("com.demo", known, wait_s=1.0)
    assert len(crashes) == 1
    assert crashes[0].stack_confirmed is True
    assert crashes[0].fault_type == "jscrash"
    assert is_hilog_block_closed(crashes[0].raw) is True
