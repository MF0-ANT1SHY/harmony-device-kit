from harmony_device_kit.crash import parse_crash_detail, normalize_frame_path


def test_js_trace_detail():
    trace = (
        "Module name:com.test.app\n"
        "Error name:TypeError\n"
        "Error message:BOOM\n"
        "Stacktrace:\n"
        "    at boom entry (entry/src/main/ets/pages/A.ets:42:7)\n"
    )
    parsed = parse_crash_detail(trace)
    assert parsed.error_name == "TypeError"
    assert parsed.error_message == "BOOM"
    assert parsed.top_app_frame.function == "boom"
    assert parsed.top_app_frame.line == 42
    assert parsed.signature()


def test_native_signal_detail():
    trace = (
        "Module name:com.test.app\n"
        "Reason:Signal:SIGSEGV(SEGV_MAPERR)\n"
        "#00 pc 0000000000012345 /system/lib64/libfoo.so\n"
    )
    parsed = parse_crash_detail(trace)
    assert parsed.error_name == "NativeCrash"
    assert parsed.is_native
    assert parsed.native_frames


def test_normalize_frame_path_keeps_module():
    assert normalize_frame_path("entry/src/main/ets/pages/A.ets").endswith(
        "entry/src/main/ets/pages/A.ets"
    )
