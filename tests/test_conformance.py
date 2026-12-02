import pytest

from testing_core.conformance import (
    leased, test_install, test_release, test_reverse_port, test_screenshot,
    test_shell, test_transfer,
)
from testing_core.fake import FakeDevice, FakeProvider
from testing_core.transport import DeviceCapabilities, DeviceFeature, DeviceKind, ShellResult


@pytest.fixture(params=[frozenset(DeviceFeature), frozenset()])
def device_provider(request):
    caps = DeviceCapabilities(DeviceKind.VIRTUAL_GENERAL, request.param)
    responses = {"echo core-conformance": ShellResult(0, "core-conformance\n"),
                 "bm dump -n qa.app": ShellResult(0, '{"bundleName":"qa.app"}'),
                 "exit 7": ShellResult(7, "")}
    return FakeProvider(lambda: FakeDevice(responses, capabilities=caps))


@pytest.fixture
def test_hap(tmp_path):
    path = tmp_path / "sample.hap"
    path.write_bytes(b"fixture")
    return path


@pytest.fixture
def remote_scratch():
    return "/data/local/tmp"


@pytest.fixture
def reverse_ports():
    return (32123, 32124)


@pytest.fixture
def test_bundle():
    return "qa.app"
