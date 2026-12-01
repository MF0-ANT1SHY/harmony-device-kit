from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from harmony_device_kit.layout import walk_layout

TEXT_INPUT_TYPES = {"TextInput", "TextArea", "Search", "RichEditor"}
SYSTEM_OVERLAY_BUNDLES = {"com.ohos.sceneboard", "com.huawei.hmos.inputmethod"}
SYSTEM_ID_PREFIXES = (
    "StatusBar",
    "BatteryComponent",
    "TimeView_",
    "KeyVirtual",
    "KeySubType",
    "KeyStatus",
    "KeyHideKbd",
    "KeyMenu",
    "KeyCustom",
    "KeyboardCanvas",
    "inputMethodPanel",
    "SkinBg",
    "status_bar_",
    "sbg_",
)


def _as_bool(value: object, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() == "true"
    return default


@dataclass(frozen=True)
class Widget:
    widget_type: str
    widget_id: str
    text: str
    description: str
    bounds: tuple[int, int, int, int]
    clickable: bool = False
    long_clickable: bool = False
    scrollable: bool = False
    checkable: bool = False
    checked: bool = False
    enabled: bool = True
    visible: bool = True
    selected: bool = False
    focused: bool = False
    bundle_name: str = ""
    page_path: str = ""

    @property
    def center(self) -> tuple[int, int]:
        x1, y1, x2, y2 = self.bounds
        return ((x1 + x2) // 2, (y1 + y2) // 2)

    @property
    def area(self) -> int:
        x1, y1, x2, y2 = self.bounds
        return max(0, x2 - x1) * max(0, y2 - y1)

    @property
    def is_text_input(self) -> bool:
        return self.widget_type in TEXT_INPUT_TYPES

    @property
    def is_interactive(self) -> bool:
        return (
            self.clickable
            or self.checkable
            or self.long_clickable
            or self.is_text_input
            or self.widget_type in ("Button", "Toggle", "Checkbox", "Radio", "Slider")
        )

    @property
    def is_system_overlay(self) -> bool:
        if self.bundle_name in SYSTEM_OVERLAY_BUNDLES:
            return True
        return any(self.widget_id.startswith(p) for p in SYSTEM_ID_PREFIXES)

    def label(self) -> str:
        return (self.text or self.description or self.widget_id or self.widget_type)[:60]

    def signature_token(self) -> str:
        return "|".join(
            (
                self.widget_type,
                self.widget_id,
                self.text[:24],
                self.description[:16],
                str(self.bounds),
            )
        )


@dataclass
class Screen:
    page: str
    widgets: list[Widget] = field(default_factory=list)
    bundle_name: str = ""
    observed_bundle: str = ""
    raw: dict | None = None

    @property
    def is_target_view(self) -> bool:
        if self.page == "unknown":
            return False
        if self.bundle_name:
            return self.observed_bundle == self.bundle_name
        return bool(self.observed_bundle)

    @property
    def app_widgets(self) -> list[Widget]:
        if self.bundle_name and self.observed_bundle != self.bundle_name:
            return []
        return [
            w
            for w in self.widgets
            if w.visible
            and w.area > 0
            and not w.is_system_overlay
            and (not self.bundle_name or not w.bundle_name or w.bundle_name == self.bundle_name)
        ]

    @property
    def text_inputs(self) -> list[Widget]:
        return [w for w in self.app_widgets if w.is_text_input and w.enabled]

    @property
    def clickables(self) -> list[Widget]:
        return [w for w in self.app_widgets if (w.clickable or w.checkable) and w.enabled]

    @property
    def interactive_widgets(self) -> list[Widget]:
        return [w for w in self.app_widgets if w.is_interactive]

    @property
    def signature(self) -> str:
        tokens = sorted(w.signature_token() for w in self.app_widgets)
        digest = hashlib.sha1((f"{self.page}\n" + "\n".join(tokens)).encode("utf-8")).hexdigest()
        return digest[:16]

    def labels(self) -> list[str]:
        return [w.label() for w in self.app_widgets]


def parse_layout(layout: dict, bundle_name: str = "") -> Screen:
    widgets: list[Widget] = []
    top_bundle = ""
    top_page = ""
    for item in walk_layout(layout):
        if item.explicit_page and not top_page and item.explicit_bundle:
            if not bundle_name or item.explicit_bundle == bundle_name:
                top_page = item.explicit_page
        if item.effective_bundle and not top_bundle:
            top_bundle = item.effective_bundle
        attrs = item.attrs
        bounds = item.bounds if item.bounds is not None else (0, 0, 0, 0)
        w = Widget(
            widget_type=str(attrs.get("type", "") or ""),
            widget_id=str(attrs.get("id", "") or ""),
            text=str(attrs.get("text", "") or ""),
            description=str(attrs.get("description", "") or ""),
            bounds=bounds,
            clickable=_as_bool(attrs.get("clickable")),
            long_clickable=_as_bool(attrs.get("longClickable")),
            scrollable=_as_bool(attrs.get("scrollable")),
            checkable=_as_bool(attrs.get("checkable")),
            checked=_as_bool(attrs.get("checked")),
            enabled=_as_bool(attrs.get("enabled"), True),
            visible=_as_bool(attrs.get("visible"), True),
            selected=_as_bool(attrs.get("selected")),
            focused=_as_bool(attrs.get("focused")),
            bundle_name=item.effective_bundle,
            page_path=item.effective_page,
        )
        if w.area > 0:
            widgets.append(w)
    bundle = bundle_name or top_bundle
    page = top_page or "unknown"
    return Screen(
        page=page,
        widgets=widgets,
        bundle_name=bundle,
        observed_bundle=top_bundle,
        raw=layout,
    )


def _text_matches(widget: Widget, wanted: str, *, exact: bool) -> bool:
    if not wanted:
        return False
    wtext = (widget.text or "").strip()
    wdesc = (widget.description or "").strip()
    if exact:
        return wtext == wanted or wdesc == wanted
    return wanted in wtext or wanted in wdesc


@dataclass(frozen=True)
class WidgetQuery:
    widget_id: str = ""
    text: str = ""
    widget_type: str = ""
    page: str = ""
    occurrence: int = 0
    generic: bool = False
    interactive: bool | None = None


def _nth(items: list[Widget], occurrence: int) -> Widget | None:
    if not items or occurrence < 0 or occurrence >= len(items):
        return None
    return items[occurrence]


def _label(widget: Widget) -> str:
    return widget.text or widget.description


def _strict_candidates(query: WidgetQuery, candidates: list[Widget]) -> list[Widget]:
    if query.widget_id:
        pool = [w for w in candidates if w.widget_id == query.widget_id]
        if query.widget_type:
            pool = [w for w in pool if w.widget_type.lower() == query.widget_type.lower()]
        if query.text:
            pool = [w for w in pool if _label(w) == query.text]
        elif not (query.widget_type and query.widget_type in TEXT_INPUT_TYPES):
            pool = [w for w in pool if not _label(w)]
        return pool
    if query.text:
        pool = [w for w in candidates if not w.widget_id]
        if query.widget_type:
            pool = [w for w in pool if w.widget_type.lower() == query.widget_type.lower()]
        return [w for w in pool if _label(w) == query.text]
    if not query.widget_type:
        return []
    pool = [w for w in candidates if not w.widget_id and w.widget_type.lower() == query.widget_type.lower()]
    if query.widget_type in TEXT_INPUT_TYPES:
        return [w for w in pool if w.is_text_input]
    return [w for w in pool if not _label(w)]


def resolve_query(
    query: WidgetQuery,
    screen: Screen,
    *,
    enabled_only: bool = False,
    strict: bool = False,
    strict_ids_only: bool = False,
    interactive_only: bool = False,
) -> Widget | None:
    if query.page and screen.page != query.page:
        return None
    candidates = screen.app_widgets
    if enabled_only and query.widget_id:
        enabled = [w for w in candidates if w.enabled]
        if enabled:
            candidates = enabled
    if query.interactive is not None:
        candidates = [w for w in candidates if w.is_interactive == query.interactive]
    if interactive_only:
        candidates = [w for w in candidates if w.is_interactive]

    if query.generic:
        pool = candidates
        if query.widget_type:
            pool = [w for w in pool if w.widget_type.lower() == query.widget_type.lower()]
        return _nth(pool, query.occurrence)

    if strict:
        return _nth(_strict_candidates(query, candidates), query.occurrence)

    if query.widget_id:
        exact = [w for w in candidates if w.widget_id == query.widget_id]
        if query.widget_type:
            exact = [w for w in exact if w.widget_type == query.widget_type]
        if query.text:
            exact = [w for w in exact if _text_matches(w, query.text, exact=True)]
        if exact:
            return _nth(exact, query.occurrence)
        if strict_ids_only:
            return None
        suffix = [w for w in candidates if w.widget_id and w.widget_id.endswith(query.widget_id)]
        if query.widget_type:
            suffix = [w for w in suffix if w.widget_type == query.widget_type]
        if query.text:
            suffix = [w for w in suffix if _text_matches(w, query.text, exact=True)]
        if suffix:
            return _nth(suffix, query.occurrence)
        if query.text:
            return None

    if query.text:
        exact = [w for w in candidates if _text_matches(w, query.text, exact=True)]
        if query.widget_type:
            exact = [w for w in exact if w.widget_type.lower() == query.widget_type.lower()]
        if exact:
            return _nth(exact, query.occurrence)
        if strict_ids_only:
            return None
        partial = [w for w in candidates if _text_matches(w, query.text, exact=False)]
        if query.widget_type:
            partial = [w for w in partial if w.widget_type.lower() == query.widget_type.lower()]
        if partial:
            return _nth(partial, query.occurrence)

    if query.widget_type:
        typed = [w for w in candidates if w.widget_type.lower() == query.widget_type.lower()]
        if not query.widget_id and not query.text:
            if query.widget_type in TEXT_INPUT_TYPES:
                typed = [w for w in typed if w.is_text_input and not w.widget_id]
            else:
                typed = [w for w in typed if not w.widget_id and not _label(w)]
        if typed:
            return _nth(typed, query.occurrence)
    return None
