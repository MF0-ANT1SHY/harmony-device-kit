from datetime import timezone
from pathlib import Path

from testing_core.faults import crash_result, fault_event, hilog_events

FIXTURES = Path(__file__).parent / "fixtures" / "ohos"


def sample(name):
    return (FIXTURES / (name + ".txt")).read_text()


def test_cpp_instances_and_cross_source_deduplication():
    raw = sample("cppcrash")
    name = "cppcrash-com.github.next.pokedex-20010053-20261203103047456.log"
    event = fault_event(raw, name, timezone.utc)
    log, = hilog_events(sample("faultlogger"))
    assert (event.record.bundle_name, event.kind, event.record.error_name) == (
        "com.github.next.pokedex", "cppcrash", "SIGABRT")
    assert event.record.stack_frames[0].startswith("/system/lib/ld-musl-aarch64.so.1+")
    assert abs(log.stamp - event.stamp) < 1 and log.pid == event.pid
    second = fault_event(raw.replace("Pid:" + event.pid, "Pid:99"), name.replace("456.log", "457.log"))
    result = crash_result([event, second], [log])
    assert (result["crash_count"], result["unique_crashes"]) == (2, 1)
    assert result["crashes"][0]["file"] == name
    assert not hilog_events(sample("faultlogger"), since=log.stamp + 1)


def test_legacy_js_and_freeze_without_native_signal():
    js = fault_event(sample("jscrash"))
    freeze = fault_event(sample("appfreeze"))
    assert js.kind == "jscrash" and js.record.error_message == "temp is not defined"
    assert "judgeDeviceType" in js.record.top_frame
    assert freeze.kind == "appfreeze" and freeze.record.error_name == "UI_BLOCK_6S"
    assert freeze.record.bundle_name == js.record.bundle_name == "com.example.jsinject"
    assert fault_event("Module name:ok.app\nHiLog:\nError name:oldError") is None


def test_only_fatal_hilog_blocks_with_exact_ownership():
    raw = sample("appkit")
    js, = hilog_events(raw)
    assert js.record.bundle_name == "com.example.tstest"
    assert js.record.error_name == "SyntaxError" and "Index.ts:67:38" in js.record.top_frame
    assert not hilog_events(raw.partition("\n")[2])
    mixed = raw.replace("com.example.tstest is", "com.example.tstest.other is")
    assert [e.record.bundle_name for e in hilog_events(mixed)] == ["com.example.tstest.other"]
    assert not hilog_events("1796293847.971 10 10 E C01/Other: user says com.example.tstest SIGSEGV")


def test_fatal_without_bundle_prefix_needs_in_window_process_identity():
    line = "1796293847.971 6727 6727 F C01/ArkCompiler: uncaught TypeError: bad value"
    assert not hilog_events(line)
    assert not hilog_events(line, pid_windows=[("6727", 1, 3, "wrong.app")])
    event, = hilog_events(line, pid_windows=[("6727", 1796293840, 1796293850, "my.app")])
    assert event.record.bundle_name == "my.app" and event.kind == "jscrash"


def test_force_stop_is_not_a_native_crash():
    line = "1796293447.955 118 118 W C02d11/APPSPAWN: [appspawn_service.c:134]my.app with pid 4584 exit with signal:"
    assert not hilog_events(line + "9")
    event, = hilog_events(line + "6")
    assert (event.pid, event.kind, event.record.bundle_name) == ("4584", "cppcrash", "my.app")


def test_live_faultlogger_half_timeout_is_not_a_crash():
    line = ("1796295538.339   113   901 I C02d11/Faultlogger_Base: AddFaultLog: "
            "Start saving Faultlog of Process:2314, Name:com.lxmusic.mobile, Reason:LIFECYCLE_HALF_TIMEOUT.")
    assert not hilog_events(line)
    assert not hilog_events(line.replace("LIFECYCLE_HALF_TIMEOUT", "THREAD_BLOCK_3S"))
    event, = hilog_events(line.replace("LIFECYCLE_HALF_TIMEOUT", "LIFECYCLE_TIMEOUT"))
    assert (event.kind, event.record.error_name) == ("appfreeze", "LIFECYCLE_TIMEOUT")


def test_different_abort_messages_at_a_shared_runtime_site_are_not_merged():
    raw = sample("cppcrash")
    message = "LastFatalMessage:[LoadJSPandaFile] load hsp failed, hsp name:missing.map.kit"
    first = fault_event(message + "\n" + raw)
    other = fault_event(message.replace("missing.map.kit", "different.kit") + "\n" + raw)
    result = crash_result([first, other], [])
    assert result["unique_crashes"] == 2
    assert "load hsp failed" in result["crashes"][0]["summary"]


def test_prefilter_preserves_real_events_and_ignores_nonfatal_errors():
    from testing_core.faults import is_fault_line

    for fixture in ("appkit", "faultlogger"):
        raw = sample(fixture)
        filtered = "\n".join(line for line in raw.splitlines() if is_fault_line(line))
        assert hilog_events(filtered) == hilog_events(raw)
    assert not is_fault_line("1796293847.971 10 10 E C01/Other: my.app missed a frame")
