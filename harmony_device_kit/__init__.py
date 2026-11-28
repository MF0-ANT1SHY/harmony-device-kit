"""harmony-device-kit: Shared HarmonyOS device adaptation layer (emulators + real devices)."""

from harmony_device_kit.capabilities import DeviceCapabilities, probe_capabilities
from harmony_device_kit.crash import (
    MATCH_QUALITY_RANK,
    CrashRecord,
    StackFrame,
    is_target_crash_reproduced,
    match_expected_crash,
    parse_harmony_crash,
)
from harmony_device_kit.device import (
    DEFAULT_REMOTE_HDC,
    HarmonyDevice,
    filter_hilog_crash_lines,
    is_tcp_target,
)
from harmony_device_kit.hap import (
    HapMetadata,
    extract_abc_ascii_strings,
    inspect_hap,
)
from harmony_device_kit.layout import (
    SYSTEM_DIALOG_BUNDLES,
    SYSTEM_DISMISS_LABELS,
    find_system_dismiss_center,
    iter_layout_nodes,
    layout_contains_bundle,
    parse_bounds,
)
from harmony_device_kit.pool import DeviceLease, DevicePool

__all__ = [
    "DEFAULT_REMOTE_HDC",
    "DeviceCapabilities",
    "probe_capabilities",
    "HarmonyDevice",
    "filter_hilog_crash_lines",
    "is_tcp_target",
    "SYSTEM_DIALOG_BUNDLES",
    "SYSTEM_DISMISS_LABELS",
    "parse_bounds",
    "iter_layout_nodes",
    "layout_contains_bundle",
    "find_system_dismiss_center",
    "StackFrame",
    "CrashRecord",
    "MATCH_QUALITY_RANK",
    "parse_harmony_crash",
    "match_expected_crash",
    "is_target_crash_reproduced",
    "HapMetadata",
    "extract_abc_ascii_strings",
    "inspect_hap",
    "DeviceLease",
    "DevicePool",
]
