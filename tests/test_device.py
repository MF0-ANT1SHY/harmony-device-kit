import re

import pytest

from testing_core import (
    Device, DeviceCapabilities, DeviceFeature, DeviceKind, FakeDevice, InputAction,
    InputKind, IntentCommandSpec, OperationTimeoutError, PreconditionError,
    ShellResult, UnsupportedCapabilityError,
)


@pytest.mark.parametrize(("method", "args", "command"), [
    ("uninstall_package", ("qa app",), "bm uninstall -n 'qa app'"),
    ("start_ability", ("app", "Main", "entry"), "aa start -b app -a Main -m entry"),
    ("force_stop", ("app",), "aa force-stop app"),
    ("clear_app_data", ("app",), "bm clean -n app -d"),
    ("dispatch_intent", (IntentCommandSpec("common_event", event_name="qa.refresh", ordered=True),),
     "cem publish -e qa.refresh -o"),
    ("read_hilog", (2,), "hilog -z 2"),
    ("read_hilog", (), "hilog -x"),
    ("list_crash_files", (), "ls -1 /data/log/faultlog/faultlogger"),
    ("read_crash_file", ("log 1",), "cat '/data/log/faultlog/faultlogger/log 1'"),
    ("dump_bundle", ("app",), "bm dump -n app"),
    ("list_processes", (), "ps -A"),
    ("dump_windows", (), "hidumper -s WindowManagerService -a -a"),
    ("dump_common_events", (), "cem dump"),
    ("device_clock", (), "date '+%Y-%m-%d %H:%M:%S %z'"),
    ("wake_and_unlock", (), "power-shell wakeup && uinput -T -m 540 1872 540 585 200"),
    ("perform_input", (InputAction(InputKind.KEY, key="2047 2062"),), "uitest uiInput keyEvent 2047 2062"),
    ("perform_input", (InputAction(InputKind.KEY, key="enter"),), "uitest uiInput keyEvent 2054"),
])
def test_one_command_raw_result(method, args, command):
    raw = ShellResult(7, "raw diagnostic\n")
    fake = FakeDevice({command: raw})
    assert getattr(Device(fake), method)(*args) is raw
    assert fake.commands == [command]


def test_device_input_text_mixed_case_ime_chunking():
    fake = FakeDevice(shell_handler=lambda cmd: ShellResult(0, ""))
    text = "AlphaBeta_" + "xY" * 30
    Device(fake).perform_input(InputAction(InputKind.CLEAR_AND_TEXT, x=300, y=500, text=text))
    cmd, = fake.commands
    assert "uitest uiInput click 300 500" in cmd
    assert "uitest uiInput keyEvent Combine 2072 2000" in cmd
    assert cmd.count("uitest uiInput inputText 300 500 ") == 2
    assert text[:40] in cmd and text[40:] in cmd


def test_dump_layout_uses_one_private_path_and_returns_raw():
    raw = ShellResult(0, '{"attributes":{}}\n')
    fake = FakeDevice(shell_handler=lambda cmd: raw)
    assert Device(fake).dump_layout() is raw
    cmd, = fake.commands
    paths = re.findall(r"/data/local/tmp/layout-[0-9a-f]+\.json", cmd)
    assert len(paths) == 3 and len(set(paths)) == 1


def test_errors_are_not_retried():
    err = OperationTimeoutError("shell", 2, "timeout")
    fake = FakeDevice({"aa force-stop app": err})
    with pytest.raises(OperationTimeoutError) as caught:
        Device(fake).force_stop("app")
    assert caught.value is err and len(fake.commands) == 1


@pytest.mark.parametrize(("method", "args"), [
    ("perform_input", (InputAction(InputKind.KEY, key=" "),)),
    ("read_crash_file", ("../other",)),
    ("read_hilog", (-1,)),
])
def test_invalid_input_not_sent(method, args):
    fake = FakeDevice()
    with pytest.raises(PreconditionError):
        getattr(Device(fake), method)(*args)
    assert not fake.commands


@pytest.mark.parametrize(("method", "args"), [
    ("perform_input", (InputAction(InputKind.RAW_EVENTS),)),
    ("perform_input", (InputAction(InputKind.CLICK),)),
    ("dump_layout", ()), ("read_hilog", ()), ("list_crash_files", ()),
    ("read_crash_file", ("x",)), ("wake_and_unlock", ()),
])
def test_unavailable_semantic_capability(method, args):
    caps = DeviceCapabilities(DeviceKind.REAL, frozenset({DeviceFeature.SHELL}))
    fake = FakeDevice(capabilities=caps)
    with pytest.raises(UnsupportedCapabilityError):
        getattr(Device(fake), method)(*args)
    assert not fake.commands


def test_transport_forwarding(tmp_path):
    fake = FakeDevice(screenshot_bytes=b"image")
    device = Device(fake)
    hap = tmp_path / "entry.hap"
    hap.write_bytes(b"entry")
    (tmp_path / "shared.hsp").touch()
    with pytest.raises(PreconditionError):
        device.install_package(tmp_path / "missing")
    assert device.install_package(tmp_path, timeout_s=42).installed
    assert tmp_path in fake.installed
    device.push_file(hap, "/remote")
    dest = tmp_path / "dest"
    device.pull_file("/remote", dest)
    assert dest.read_bytes() == b"entry"
    assert device.capture_screenshot(dest) == dest.read_bytes() == b"image"
    assert device.bind_reverse_port(8080, 18080)
    assert fake.ports == {8080: 18080}
