"""HarmonyOS ArkUI hierarchy model used by Sapienz's MotifCore and States Logger.

``uitest dumpLayout`` returns the live ArkUI tree.  This module flattens it into
widgets, computes a screen signature, matches replayable selectors, and derives the
skin-coverage tokens of the paper (§3.3): screens (activities) and GUI widget states.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Iterable


_BOUNDS_RE = re.compile(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]")

#: ArkUI input components that accept sealed strings.
TEXT_INPUT_TYPES = {"TextInput", "TextArea", "Search", "RichEditor"}

#: System overlays that are not part of the app under test.
_SYSTEM_BUNDLES = {"com.ohos.sceneboard", "com.huawei.hmos.inputmethod"}

#: Widget id prefixes belonging to the system status bar / IME, excluded from
#: signatures and coverage so clock ticks cannot masquerade as app progress.
_SYSTEM_ID_PREFIXES = (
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
        """True for widgets that can receive a user event, even when disabled.

        Disabled ArkUI buttons report ``clickable=false``, but a motif pass must still
        visit them in DOM order: by the time the pass reaches a gated button, preceding
        toggles may have enabled it.  This mirrors Android's UiObject snapshot semantics.
        """
        return (
            self.clickable
            or self.checkable
            or self.long_clickable
            or self.is_text_input
            or self.widget_type in ("Button", "Toggle", "Checkbox", "Radio", "Slider")
        )

    @property
    def is_system(self) -> bool:
        if self.bundle_name in _SYSTEM_BUNDLES:
            return True
        return any(self.widget_id.startswith(p) for p in _SYSTEM_ID_PREFIXES)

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
    """A snapshot of the app under test's ArkUI hierarchy."""

    page: str
    widgets: list[Widget] = field(default_factory=list)
    #: Target bundle requested by the caller.
    bundle_name: str = ""
    #: Bundle that actually owns the root of this hierarchy (may be a system overlay).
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
            and not w.is_system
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
        """All event-receiving widgets in DOM order (enabled or not)."""
        return [w for w in self.app_widgets if w.is_interactive]

    @property
    def signature(self) -> str:
        tokens = sorted(w.signature_token() for w in self.app_widgets)
        digest = hashlib.sha1((f"{self.page}\n" + "\n".join(tokens)).encode("utf-8")).hexdigest()
        return digest[:16]

    def state_tokens(self, mode: str = "screens") -> set[str]:
        """Coverage tokens.

        ``screens`` is the paper's skin coverage (distinct activities/pages).
        ``widgets`` additionally counts GUI widget states (the paper cites this as a
        related metric, not as its own activity coverage).
        """
        if not self.is_target_view:
            return set()
        tokens = {f"screen:{self.page}"}
        if mode != "widgets":
            return tokens
        for w in self.app_widgets:
            if not (w.widget_id or w.text or w.clickable or w.checkable):
                continue
            tokens.add(
                "widget:"
                + "|".join(
                    (
                        self.page,
                        w.widget_type,
                        w.widget_id,
                        w.text[:24],
                        f"en={int(w.enabled)}",
                        f"ck={int(w.checked)}",
                    )
                )
            )
        return tokens

    def labels(self) -> list[str]:
        return [w.label() for w in self.app_widgets]


def parse_layout(layout: dict, bundle_name: str = "") -> Screen:
    """Flatten a ``uitest dumpLayout`` JSON tree into a :class:`Screen`."""
    widgets: list[Widget] = []
    root_bundle = ""
    root_page = ""

    def walk(node: dict, inherited_bundle: str, inherited_page: str) -> None:
        nonlocal root_bundle, root_page
        attrs = node.get("attributes", {}) or {}
        m = _BOUNDS_RE.match(str(attrs.get("bounds", "")))
        bounds = (
            (int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)))
            if m
            else (0, 0, 0, 0)
        )
        own_bundle = str(attrs.get("bundleName", "") or "")
        eff_bundle = own_bundle or inherited_bundle
        own_page = str(attrs.get("pagePath", "") or "")
        if own_bundle and inherited_bundle and own_bundle != inherited_bundle:
            eff_page = own_page  # never inherit a page across a bundle boundary
        else:
            eff_page = own_page or inherited_page
        if own_page and not root_page and own_bundle:
            # Only an explicitly owned page can establish the view; an anonymous
            # parent must not lend its pagePath to a target-owned descendant.
            if not bundle_name or own_bundle == bundle_name:
                root_page = own_page
        if eff_bundle and not root_bundle:
            root_bundle = eff_bundle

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
            bundle_name=eff_bundle,
            page_path=eff_page,
        )
        if w.area > 0:
            widgets.append(w)
        for child in node.get("children", []) or []:
            if isinstance(child, dict):
                walk(child, eff_bundle, eff_page)

    if isinstance(layout, dict):
        walk(layout, "", "")

    bundle = bundle_name or root_bundle
    page = root_page or "unknown"
    return Screen(
        page=page,
        widgets=widgets,
        bundle_name=bundle,
        observed_bundle=root_bundle,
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
    """Generic ArkUI widget query (fuzzer-agnostic)."""

    widget_id: str = ""
    text: str = ""
    widget_type: str = ""
    page: str = ""
    occurrence: int = 0
    #: True means "any widget of this component type"; exact identity fields are
    #: not interpreted as absence constraints.  Used by random atomic events.
    generic: bool = False
    #: Interaction class of the target.  None = unspecified (generic query);
    #: True = actionable widget; False = passive display widget.  A model entry
    #: keeps its class so a passive label cannot resolve to a clickable neighbor.
    interactive: bool | None = None


def _nth(items: list[Widget], occurrence: int) -> Widget | None:
    if not items:
        return None
    if occurrence < 0 or occurrence >= len(items):
        return None
    return items[occurrence]


def _label(widget: Widget) -> str:
    """The stable display identity used by selectors (text wins over description)."""
    return widget.text or widget.description


def _strict_candidates(query: WidgetQuery, candidates: list[Widget]) -> list[Widget]:
    """Exact identity candidates for paper-mode resolution.

    A selector that omits the id means "this widget has no id".  A selector that
    omits the label means "this widget has no label" (or, for editable controls,
    that the label is the mutable value and therefore not part of identity).
    Occurrence is always counted inside that exact identity class, never across
    neighbours with a different id or label.
    """
    if query.widget_id:
        pool = [w for w in candidates if w.widget_id == query.widget_id]
        if query.widget_type:
            pool = [
                w for w in pool if w.widget_type.lower() == query.widget_type.lower()
            ]
        if query.text:
            pool = [w for w in pool if _label(w) == query.text]
        elif not (query.widget_type and query.widget_type in TEXT_INPUT_TYPES):
            # An id-bearing selector with no label denotes an unlabeled control.
            # Text inputs are exempt: their value is never identity, so the
            # selector carries only the id.
            pool = [w for w in pool if not _label(w)]
        return pool

    if query.text:
        pool = [w for w in candidates if not w.widget_id]
        if query.widget_type:
            pool = [
                w for w in pool if w.widget_type.lower() == query.widget_type.lower()
            ]
        return [w for w in pool if _label(w) == query.text]

    if not query.widget_type:
        return []
    pool = [
        w
        for w in candidates
        if not w.widget_id and w.widget_type.lower() == query.widget_type.lower()
    ]
    if query.widget_type in TEXT_INPUT_TYPES:
        # The editable value is not identity; an id-less field is addressed by its
        # position among the other id-less fields of the same component type.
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
    """Resolve a widget query against a live screen.

    ``strict`` requires every supplied identity field (page, component type, id,
    full label, occurrence) and forbids fuzzy/type substitution (paper mode).
    A missing id or label is itself part of the identity: it only matches widgets
    that also lack that field.  ``strict_ids_only`` forbids id suffix substitution
    but keeps documented label/type fallbacks (regression mode).
    """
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
        # Random atomic events name only a component type; the first matching
        # actionable widget is a valid target.
        pool = candidates
        if query.widget_type:
            pool = [
                w for w in pool if w.widget_type.lower() == query.widget_type.lower()
            ]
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
        suffix = [
            w for w in candidates if w.widget_id and w.widget_id.endswith(query.widget_id)
        ]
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
            exact = [
                w for w in exact if w.widget_type.lower() == query.widget_type.lower()
            ]
        if exact:
            return _nth(exact, query.occurrence)
        if strict_ids_only:
            return None
        partial = [w for w in candidates if _text_matches(w, query.text, exact=False)]
        if query.widget_type:
            partial = [
                w for w in partial if w.widget_type.lower() == query.widget_type.lower()
            ]
        if partial:
            return _nth(partial, query.occurrence)

    if query.widget_type:
        typed = [
            w for w in candidates if w.widget_type.lower() == query.widget_type.lower()
        ]
        if not query.widget_id and not query.text:
            # A type-only selector denotes a component with no id and no label
            # (for editable controls, no id and therefore no stable label).
            if query.widget_type in TEXT_INPUT_TYPES:
                typed = [w for w in typed if w.is_text_input and not w.widget_id]
            else:
                typed = [w for w in typed if not w.widget_id and not _label(w)]
        if typed:
            return _nth(typed, query.occurrence)
    return None


def screen_tokens(screens: Iterable[Screen]) -> set[str]:
    tokens: set[str] = set()
    for s in screens:
        tokens.update(s.state_tokens())
    return tokens
