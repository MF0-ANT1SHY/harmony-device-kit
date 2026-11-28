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

## Replay adapter (`ReplayDevice`)

`harmony_device_kit.replay.ReplayDevice` is the operation-level contract used by
Sapienz-style directed testers: boolean action status, one-round-trip observation with
transport separation, run-scoped crash collection, exact-text entry, installation
checks and screenshot witnesses. It subclasses the transport `HarmonyDevice`.

`harmony_device_kit.ui_model` supplies the fuzzer-neutral ArkUI model (`Widget`,
`Screen`, `parse_layout`, `WidgetQuery`, `resolve_query`, coverage tokens). `strict`
resolution requires every supplied identity field; `strict_ids_only` keeps exact ids
while allowing the documented label/type fallbacks for regression runs.

`harmony_device_kit.crash.parse_crash_detail` supplies an ordered JS/native trace with
module-relative frame identity; `ParsedCrash.signature()` is the canonical archive key.
