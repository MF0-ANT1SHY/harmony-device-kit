# harmony-device-kit

Fuzzing-algorithm-agnostic HarmonyOS device adaptation layer for both ARM64 KVM emulators and physical HarmonyOS devices (e.g., USB/TCP devices).

## Decoupled Capabilities

- **`harmony_device_kit.device` (`HarmonyDevice`)**:
  - Unified transport: persistent PTY `hdc shell` (~50ms latency, echo-proof readiness handshake, TCP `tconn` self-healing without breaking USB serial targets), optional direct HVC virtio-console for local KVM emulators, and SSH ControlMaster multiplexing.
  - Huawei Pinyin IME-safe ArkUI `input_text` (mixed-case/numeric chunking, clear, Enter flush, keyboard dismissal) plus optional `fast_uitest_input`.
  - Target-scoped `clean_app_and_faultlogs`, run-start timestamp/marker (`mark_run_start`), 3-retry `start_ability`, batched `poll_crash_and_layout`, host-side `filter_hilog_crash_lines` (no guest `awk` dependency), and generic hilog/UID/CommonEvent helpers.
- **`harmony_device_kit.capabilities` (`DeviceCapabilities`, `probe_capabilities`)**:
  - Runtime capability probing (`is_emulator`, `is_root`, `can_read_faultlogger`, `has_uprobes`, `has_hvc`) for graceful degradation between root KVM emulators and non-root commercial devices.
- **`harmony_device_kit.layout`**:
  - Generic `uitest dumpLayout` tree traversal with `bundleName` propagation, foreign/system overlay pruning, and strictly-scoped HarmonyOS system dialog dismissal.
- **`harmony_device_kit.crash`**:
  - Unified HarmonyOS `AppKit`/`ArkCompiler`/`faultlogger` crash parser and expected-trace matcher.
- **`harmony_device_kit.hap`**:
  - Generic `.hap` `module.json` / `main_pages.json` inspector and Panda `.abc` MUTF-8 ULEB128 string-pool reader.
- **`harmony_device_kit.pool` (`DevicePool`, `DeviceLease`)**:
  - Parallel device pool with cross-process advisory file locks (`fcntl.flock`) to prevent multi-agent contention on emulators or physical devices.
