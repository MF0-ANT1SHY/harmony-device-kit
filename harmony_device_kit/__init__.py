"""harmony-device-kit: Shared HarmonyOS device adaptation layer (emulators + real devices)."""

from harmony_device_kit.capabilities import DeviceCapabilities, probe_capabilities
from harmony_device_kit.crash import (
    MATCH_QUALITY_RANK,
    CrashRecord,
    ParsedCrash,
    StackFrame,
    is_target_crash_reproduced,
    match_expected_crash,
    normalize_frame_path,
    parse_crash_detail,
    parse_harmony_crash,
)
from harmony_device_kit.device import (
    DEFAULT_REMOTE_HDC,
    HarmonyDevice,
    filter_hilog_crash_lines,
    is_tcp_target,
)
from harmony_device_kit.faultlog import (
    FAULTLOG_DIR,
    CrashInfo,
    bundle_matches_module,
    is_hilog_block_closed,
    normalize_error_name,
    normalize_stack_frame,
    parse_appkit_hilog_crashes,
    parse_faultlog,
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
from harmony_device_kit.replay import ReplayCrash, ReplayDevice
from harmony_device_kit.ui_model import (
    Screen,
    Widget,
    WidgetQuery,
    parse_layout,
    resolve_query,
)
from harmony_device_kit.session import (
    DeviceError,
    HarmonyTestDevice,
    discover_hdc_bin,
)

__all__ = [
    "DEFAULT_REMOTE_HDC",
    "FAULTLOG_DIR",
    "DeviceCapabilities",
    "probe_capabilities",
    "DeviceError",
    "discover_hdc_bin",
    "HarmonyDevice",
    "HarmonyTestDevice",
    "filter_hilog_crash_lines",
    "is_tcp_target",
    "CrashInfo",
    "bundle_matches_module",
    "is_hilog_block_closed",
    "normalize_error_name",
    "normalize_stack_frame",
    "parse_appkit_hilog_crashes",
    "parse_faultlog",
    "SYSTEM_DIALOG_BUNDLES",
    "SYSTEM_DISMISS_LABELS",
    "parse_bounds",
    "iter_layout_nodes",
    "layout_contains_bundle",
    "find_system_dismiss_center",
    "StackFrame",
    "CrashRecord",
    "ParsedCrash",
    "parse_crash_detail",
    "normalize_frame_path",
    "MATCH_QUALITY_RANK",
    "parse_harmony_crash",
    "match_expected_crash",
    "is_target_crash_reproduced",
    "HapMetadata",
    "extract_abc_ascii_strings",
    "inspect_hap",
    "DeviceLease",
    "DevicePool",
    "ReplayDevice",
    "ReplayCrash",
    "Widget",
    "Screen",
    "WidgetQuery",
    "parse_layout",
    "resolve_query",
]
