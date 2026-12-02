from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional, Protocol


class InputKind(str, Enum):
    CLICK = "click"
    LONG_CLICK = "long_click"
    SWIPE = "swipe"
    BACK = "back"
    KEY = "key"
    TEXT = "text"
    CLEAR_AND_TEXT = "clear_and_text"
    RAW_EVENTS = "raw_events"


@dataclass(frozen=True)
class InputAction:
    kind: InputKind
    x: int = 0
    y: int = 0
    x2: int = 0
    y2: int = 0
    velocity: int = 800
    duration_ms: int = 0
    key: str = ""
    text: str = ""
    clear: bool = True
    fast_text: bool = False
    raw_events: tuple[dict, ...] = ()
    screen_width: int = 0
    screen_height: int = 0


@dataclass(frozen=True)
class ProcessInfo:
    alive: bool | None
    pid: int | None = None
    start_tick: int | None = None
    pids: tuple[int, ...] = ()


@dataclass(frozen=True)
class ProcessCounters:
    pid: int
    start_tick: int
    cpu_ns: int
    pss_bytes: int


class ForegroundState(str, Enum):
    FOREGROUND = "foreground"
    BACKGROUND = "background"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class BundleModuleInfo:
    module_name: str
    hap_path: str
    sha256: str = ""
    abilities: tuple[str, ...] = ()


@dataclass(frozen=True)
class BundleInfo:
    bundle_name: str
    entry_module: str
    uid: int | None
    abilities: tuple[str, ...]
    modules: tuple[BundleModuleInfo, ...]
    version_code: int | None = None
    version_name: str = ""


@dataclass(frozen=True)
class IntentCommandSpec:
    kind: str
    bundle_name: str = ""
    ability_name: str = ""
    module_name: str = ""
    action: str = ""
    uri: str = ""
    mime_type: str = ""
    entities: tuple[str, ...] = ()
    flags: int | None = None
    params: tuple[tuple[str, str, object], ...] = ()
    event_name: str = ""
    ordered: bool = False
    sticky: bool = False
    permission: str = ""


@dataclass(frozen=True)
class HapManifest:
    source_path: Path
    bundle_name: str
    ability_name: str
    module_name: str
    module_type: str
    raw_app: dict
    raw_module: dict
    abilities: tuple[dict, ...] = ()
    extension_abilities: tuple[dict, ...] = ()
    request_permissions: tuple[str, ...] = ()
    pages: tuple[str, ...] = ()
    profiles: dict[str, dict] = field(default_factory=dict)


@dataclass(frozen=True)
class LayoutNode:
    node: dict
    attrs: dict
    depth: int
    parent_index: Optional[int]
    sibling_index: int
    preorder: int
    explicit_bundle: str
    effective_bundle: str
    explicit_page: str
    effective_page: str
    bounds: Optional[tuple[int, int, int, int]]


@dataclass
class CrashRecord:
    bundle_name: str
    error_name: str
    error_message: str
    stack_frames: list[str] = field(default_factory=list)
    raw_log: str = ""
    step: int = 0
    elapsed_s: float = 0.0

    @property
    def top_frame(self) -> str:
        return self.stack_frames[0] if self.stack_frames else ""

    @property
    def signature(self) -> str:
        return f"{self.error_name}|{self.top_frame or self.error_message[:80]}"


@dataclass(frozen=True)
class LayoutTree:
    nodes: tuple[LayoutNode, ...]


@dataclass(frozen=True)
class CommonEventList:
    events: tuple[str, ...]


class Parser(Protocol):
    def layout(self, raw: str) -> LayoutTree: ...
    def crash(self, raw: str) -> CrashRecord | None: ...
    def bundle(self, raw: str) -> BundleInfo | None: ...
    def processes(self, raw: str, bundle_name: str) -> ProcessInfo: ...
    def counters(self, raw: str) -> ProcessCounters: ...
    def foreground(self, raw: str, bundle_name: str) -> ForegroundState: ...
    def common_events(self, raw: str, bundle_name: str) -> CommonEventList: ...
    def manifest(self, path: Path) -> HapManifest: ...
