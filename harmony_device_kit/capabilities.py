"""Runtime capability probing for HarmonyOS KVM emulators and real devices."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from harmony_device_kit.device import HarmonyDevice


@dataclass(frozen=True)
class DeviceCapabilities:
    """Probed runtime capabilities of a HarmonyOS target (emulator or real device)."""

    is_emulator: bool = False
    is_root: bool = False
    can_read_faultlogger: bool = False
    has_uprobes: bool = False
    has_hvc: bool = False
    transport: str = "hdc"


def probe_capabilities(device: HarmonyDevice) -> DeviceCapabilities:
    """Probe target capabilities in a single batched shell round-trip."""
    cmd = (
        "([ \"$(id -u 2>/dev/null)\" = \"0\" ] && echo __CAP_ROOT__ || true); "
        "([ -r /data/log/faultlog/faultlogger ] && echo __CAP_FAULTLOG__ || true); "
        "(([ -e /sys/kernel/debug/tracing/uprobe_events ] || [ -e /sys/kernel/tracing/uprobe_events ]) "
        "&& echo __CAP_UPROBES__ || true); "
        "((getprop ro.hardware 2>/dev/null; uname -a 2>/dev/null; ls /dev/hvc* 2>/dev/null) "
        "| grep -qiE 'qemu|virt|hvc|emulator' && echo __CAP_EMU__ || true)"
    )
    _, out = device.shell(cmd, timeout=15)
    is_emu = "__CAP_EMU__" in out or device.is_tcp_target
    has_hvc = device._hvc_addr() is not None
    transport = "hvc" if has_hvc else ("ssh+hdc" if device.ssh_host else "pty+hdc")
    return DeviceCapabilities(
        is_emulator=is_emu,
        is_root="__CAP_ROOT__" in out,
        can_read_faultlogger="__CAP_FAULTLOG__" in out,
        has_uprobes="__CAP_UPROBES__" in out,
        has_hvc=has_hvc,
        transport=transport,
    )
