from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterator, Optional

_UNSIGNED_BOUNDS_RE = re.compile(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]")
_SIGNED_BOUNDS_RE = re.compile(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]")

LOCKSCREEN_BUNDLES: frozenset[str] = frozenset({
    "com.ohos.screenlock",
    "com.huawei.hmos.screenlock",
})

IME_BUNDLES: frozenset[str] = frozenset({
    "com.huawei.hmos.inputmethod",
    "com.ohos.inputmethod",
})

SYSTEM_CHROME_BUNDLES: frozenset[str] = frozenset({
    "com.ohos.sceneboard",
    "com.ohos.systemui",
})

SYSTEM_DIALOG_BUNDLES: frozenset[str] = frozenset({
    "com.ohos.permissionmanager",
    "com.huawei.hmos.permissionmanager",
    "com.ohos.notificationdialog",
    "com.ohos.systemui",
    "com.ohos.sceneboard",
    "com.huawei.hmos.dialog",
    "com.ohos.dlpmanager",
    "com.huawei.hmos.privacycenter",
})

SYSTEM_DISMISS_LABELS: tuple[str, ...] = (
    "始终允许",
    "仅使用期间允许",
    "允许",
    "同意并继续",
    "同意",
    "下一步",
    "完成",
    "开始使用",
    "确定",
    "我知道了",
    "知道了",
    "跳过",
    "暂不更新",
    "以后再说",
    "立即体验",
    "Allow",
    "Agree",
    "Skip",
    "OK",
)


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


@dataclass(frozen=True)
class WindowSlice:
    index: int
    bundle_name: str
    page_path: str
    bounds: Optional[tuple[int, int, int, int]]
    occluding_rects: tuple[tuple[int, int, int, int], ...]
    node: dict


def parse_bounds(
    bounds_str: str,
    *,
    allow_signed: bool = False,
) -> Optional[tuple[int, int, int, int]]:
    pat = _SIGNED_BOUNDS_RE if allow_signed else _UNSIGNED_BOUNDS_RE
    m = pat.search(str(bounds_str or ""))
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))


def walk_layout(
    layout: Optional[dict],
    *,
    target_bundle: str = "",
    allow_signed_bounds: bool = False,
) -> Iterator[LayoutNode]:
    if not isinstance(layout, dict):
        return
    counter = 0

    def _walk(
        node: dict,
        depth: int,
        parent_index: Optional[int],
        sibling_index: int,
        inherited_bundle: str,
        inherited_page: str,
    ) -> Iterator[LayoutNode]:
        nonlocal counter
        attrs = node.get("attributes") or {}
        own_b = str(attrs.get("bundleName", "") or "")
        eff_b = own_b or inherited_bundle
        if target_bundle and own_b and own_b != target_bundle:
            return
        own_p = str(attrs.get("pagePath", "") or "")
        if own_b and inherited_bundle and own_b != inherited_bundle:
            eff_p = own_p
        else:
            eff_p = own_p or inherited_page
        idx = counter
        counter += 1
        b = parse_bounds(str(attrs.get("bounds", "")), allow_signed=allow_signed_bounds)
        yield LayoutNode(
            node=node,
            attrs=attrs,
            depth=depth,
            parent_index=parent_index,
            sibling_index=sibling_index,
            preorder=idx,
            explicit_bundle=own_b,
            effective_bundle=eff_b,
            explicit_page=own_p,
            effective_page=eff_p,
            bounds=b,
        )
        for s_idx, ch in enumerate(node.get("children") or []):
            if isinstance(ch, dict):
                yield from _walk(ch, depth + 1, idx, s_idx, eff_b, eff_p)

    yield from _walk(layout, 0, None, 0, "", "")


def iter_layout_nodes(
    layout: Optional[dict],
    target_bundle: str = "",
) -> Iterator[tuple[dict, str]]:
    for item in walk_layout(layout, target_bundle=target_bundle):
        yield item.node, item.effective_bundle


def iter_visible_windows(
    layout: Optional[dict],
    *,
    allow_signed_bounds: bool = False,
) -> list[WindowSlice]:
    if not isinstance(layout, dict):
        return []
    attrs = layout.get("attributes") or {}
    children = [ch for ch in (layout.get("children") or []) if isinstance(ch, dict)]
    if not attrs.get("bundleName") and children and any((ch.get("attributes") or {}).get("bundleName") for ch in children):
        window_nodes = children
    else:
        window_nodes = [layout]

    visible: list[tuple[int, str, str, Optional[tuple[int, int, int, int]], dict]] = []
    for idx, wnode in enumerate(window_nodes):
        wattrs = wnode.get("attributes") or {}
        if str(wattrs.get("visible", "true")).lower() == "false":
            continue
        b = parse_bounds(str(wattrs.get("bounds", "")), allow_signed=allow_signed_bounds)
        page = str(wattrs.get("pagePath", "") or "")
        if not page:
            for item in walk_layout(wnode, allow_signed_bounds=allow_signed_bounds):
                if item.explicit_page:
                    page = item.explicit_page
                    break
        visible.append((idx, str(wattrs.get("bundleName", "") or ""), page, b, wnode))

    slices: list[WindowSlice] = []
    for pos, (idx, bundle, page, bounds, wnode) in enumerate(visible):
        occluding = tuple(
            ob for _, _, _, ob, _ in visible[pos + 1 :] if ob is not None and ob[2] > ob[0] and ob[3] > ob[1]
        )
        slices.append(
            WindowSlice(
                index=idx,
                bundle_name=bundle,
                page_path=page,
                bounds=bounds,
                occluding_rects=occluding,
                node=wnode,
            )
        )
    return slices


def rect_contains_point(rect: tuple[int, int, int, int], x: int, y: int) -> bool:
    return rect[0] <= x < rect[2] and rect[1] <= y < rect[3]


def rect_covered_by(
    rect: tuple[int, int, int, int],
    occluding_rects: tuple[tuple[int, int, int, int], ...],
) -> bool:
    x1, y1, x2, y2 = rect
    if x2 <= x1 or y2 <= y1:
        return True
    cx, cy = (x1 + x2) // 2, (y1 + y2) // 2
    return any(rect_contains_point(occ, cx, cy) for occ in occluding_rects)


def is_lockscreen_bundle(bundle: str) -> bool:
    return bundle in LOCKSCREEN_BUNDLES


def is_ime_bundle(bundle: str) -> bool:
    return bundle in IME_BUNDLES


def is_system_chrome_bundle(bundle: str) -> bool:
    return bundle in SYSTEM_CHROME_BUNDLES


def layout_contains_bundle(layout: Optional[dict], target_bundle: str) -> bool:
    if not layout or not target_bundle:
        return True
    found_any_bundle = False
    for item in walk_layout(layout):
        if item.explicit_bundle:
            found_any_bundle = True
            if item.explicit_bundle == target_bundle:
                return True
    return not found_any_bundle


def find_system_dismiss_node(
    layout: Optional[dict],
    target_bundle: str,
    *,
    system_bundles: frozenset[str] = SYSTEM_DIALOG_BUNDLES,
    dismiss_labels: tuple[str, ...] = SYSTEM_DISMISS_LABELS,
    allow_unknown_owner: bool = False,
) -> Optional[LayoutNode]:
    if not isinstance(layout, dict):
        return None
    found: list[tuple[str, LayoutNode]] = []
    for item in walk_layout(layout, allow_signed_bounds=True):
        eff_b = item.effective_bundle
        if eff_b == target_bundle:
            continue
        if eff_b:
            if eff_b not in system_bundles:
                continue
        elif not allow_unknown_owner:
            continue
        attrs = item.attrs
        if str(attrs.get("enabled", "true")).lower() == "false":
            continue
        if str(attrs.get("visible", "true")).lower() == "false":
            continue
        txt = str(attrs.get("text", "") or "").strip()
        desc = str(attrs.get("description", "") or "").strip()
        if txt in dismiss_labels or desc in dismiss_labels:
            b = item.bounds
            if b is not None and b[2] > b[0] and b[3] > b[1]:
                found.append((txt or desc, item))
    if not found:
        return None
    for label in dismiss_labels:
        for lbl, item in found:
            if lbl == label:
                return item
    return found[0][1]


def find_system_dismiss_center(
    layout: Optional[dict],
    target_bundle: str,
    system_bundles: frozenset[str] = SYSTEM_DIALOG_BUNDLES,
    dismiss_labels: tuple[str, ...] = SYSTEM_DISMISS_LABELS,
    *,
    allow_unknown_owner: bool = False,
) -> Optional[tuple[int, int]]:
    node = find_system_dismiss_node(
        layout,
        target_bundle,
        system_bundles=system_bundles,
        dismiss_labels=dismiss_labels,
        allow_unknown_owner=allow_unknown_owner,
    )
    if node is None or node.bounds is None:
        return None
    b = node.bounds
    return ((b[0] + b[2]) // 2, (b[1] + b[3]) // 2)
