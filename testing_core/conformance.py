"""Run: pytest -p YOUR_FIXTURE_MODULE --pyargs testing_core.conformance

Supply device_provider, test_hap and test_bundle (a disposable HAP and its bundle name), reverse_ports
(device, host), and remote_scratch (a writable directory on the leased device).
Use a disposable target; installations and transfers may survive lease release.
"""
import shlex
from uuid import uuid4

import pytest

from .errors import InvalidStateError, UnsupportedCapabilityError
from .transport import DeviceFeature, DeviceProvider, DeviceState, ManagedDevice


@pytest.fixture
def leased(device_provider):
    assert isinstance(device_provider, DeviceProvider)
    device = device_provider.acquire()
    try:
        assert isinstance(device, ManagedDevice)
        assert device.state == DeviceState.READY
        yield device
    finally:
        device_provider.release(device)
    assert device.state == DeviceState.RELEASED


def check(device, feature, operation):
    if device.capabilities().supports(feature):
        return operation()
    with pytest.raises(UnsupportedCapabilityError):
        operation()


def test_shell(leased):
    result = check(leased, DeviceFeature.SHELL, lambda: leased.shell("echo core-conformance"))
    if leased.capabilities().supports(DeviceFeature.SHELL):
        assert result.exit_code == 0 and result.output.strip() == "core-conformance"
        assert leased.shell("exit 7").exit_code == 7


def test_transfer(leased, tmp_path, remote_scratch):
    remote = f"{remote_scratch}/core-{uuid4().hex}"
    source, dest = tmp_path / "source", tmp_path / "dest"
    source.write_bytes(bytes(range(256)))
    check(leased, DeviceFeature.FILE_TRANSFER, lambda: leased.push(source, remote))
    check(leased, DeviceFeature.FILE_TRANSFER, lambda: leased.pull(remote, dest))
    if leased.capabilities().supports(DeviceFeature.FILE_TRANSFER):
        assert dest.read_bytes() == source.read_bytes()


def test_install(leased, test_hap, test_bundle):
    result = check(leased, DeviceFeature.INSTALL_PACKAGE, lambda: leased.install(test_hap))
    if leased.capabilities().supports(DeviceFeature.INSTALL_PACKAGE):
        assert result.installed is True
        if leased.capabilities().supports(DeviceFeature.SHELL):
            info = leased.shell(shlex.join(["bm", "dump", "-n", test_bundle]))
            assert info.exit_code == 0 and test_bundle in info.output
            assert "error:" not in info.output.lower()


def test_screenshot(leased, tmp_path):
    path = tmp_path / "screenshot"
    result = check(leased, DeviceFeature.SCREENSHOT, lambda: leased.screenshot(path))
    if leased.capabilities().supports(DeviceFeature.SCREENSHOT):
        assert result and path.read_bytes() == result


def test_reverse_port(leased, reverse_ports):
    result = check(leased, DeviceFeature.REVERSE_PORT, lambda: leased.bind_reverse_port(*reverse_ports))
    if leased.capabilities().supports(DeviceFeature.REVERSE_PORT):
        assert result is True


def test_release(leased):
    leased.release()
    leased.release()
    assert leased.state == DeviceState.RELEASED
    with pytest.raises(InvalidStateError):
        leased.shell("echo core-conformance")
