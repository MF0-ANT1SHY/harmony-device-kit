"""Generic ArkUI `uitest dumpLayout` tree traversal and system-overlay helpers."""

from __future__ import annotations

import re
from typing import Iterator, Optional

_BOUNDS_RE = re.compile(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]")

# Recognized HarmonyOS system dialog bundles (strictly scoped — never dismiss arbitrary foreign apps)
SYSTEM_DIALOG_BUNDLES: frozenset[str] = frozenset({
    "com.ohos.permissionmanager",
    "com.huawei.hmos.permissionmanager",
    "com.ohos.systemui",
    "com.ohos.sceneboard",
    "com.huawei.hmos.dialog",
    "com.ohos.dlpmanager",
    "com.huawei.hmos.privacycenter",
})

# Standard HarmonyOS permission / privacy / consent dialog dismissal labels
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


def parse_bounds(bounds_str: str) -> Optional[tuple[int, int, int, int]]:
    """Parse an ArkUI bounds string `'[x1,y1][x2,y2]'` into `(x1, y1, x2, y2)`."""
    m = _BOUNDS_RE.search(str(bounds_str or ""))
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))


def iter_layout_nodes(
    layout: Optional[dict],
    target_bundle: str = "",
) -> Iterator[tuple[dict, str]]:
    """Depth-first yield `(node, effective_bundle_name)` from a `uitest dumpLayout` tree.

    Propagates `bundleName` from enclosing WindowScene nodes to children. When
    `target_bundle` is non-empty, subtrees explicitly belonging to foreign/system
    bundles are pruned.
    """
    if not isinstance(layout, dict):
        return

    def _walk(node: dict, inherited_bundle: str) -> Iterator[tuple[dict, str]]:
        attrs = node.get("attributes") or {}
        own_b = str(attrs.get("bundleName", "") or "")
        eff_b = own_b or inherited_bundle
        if target_bundle and own_b and own_b != target_bundle:
            return
        yield node, eff_b
        for ch in node.get("children") or []:
            if isinstance(ch, dict):
                yield from _walk(ch, eff_b)

    yield from _walk(layout, "")


def layout_contains_bundle(layout: Optional[dict], target_bundle: str) -> bool:
    """Return True if `target_bundle` has an active window node in `layout`.

    If no node in the tree carries a `bundleName` attribute (e.g., minimal unit-test
    fixtures), returns True rather than falsely rejecting the layout.
    """
    if not layout or not target_bundle:
        return True
    found_any_bundle = False
    stack = [layout]
    while stack:
        node = stack.pop()
        attrs = node.get("attributes") or {}
        b = str(attrs.get("bundleName", "") or "")
        if b:
            found_any_bundle = True
            if b == target_bundle:
                return True
        for ch in node.get("children") or []:
            if isinstance(ch, dict):
                stack.append(ch)
    return not found_any_bundle


def find_system_dismiss_center(
    layout: Optional[dict],
    target_bundle: str,
    system_bundles: frozenset[str] = SYSTEM_DIALOG_BUNDLES,
    dismiss_labels: tuple[str, ...] = SYSTEM_DISMISS_LABELS,
) -> Optional[tuple[int, int]]:
    """Find the click center of a blocking HarmonyOS system permission/privacy dialog button."""
    if not isinstance(layout, dict):
        return None
    found: list[tuple[str, tuple[int, int]]] = []
    for node, eff_b in iter_layout_nodes(layout):
        if eff_b not in system_bundles or eff_b == target_bundle:
            continue
        attrs = node.get("attributes") or {}
        if str(attrs.get("enabled", "true")).lower() == "false":
            continue
        if str(attrs.get("visible", "true")).lower() == "false":
            continue
        txt = str(attrs.get("text", "") or "").strip()
        desc = str(attrs.get("description", "") or "").strip()
        if txt in dismiss_labels or desc in dismiss_labels:
            b = parse_bounds(str(attrs.get("bounds", "")))
            if b is not None and b[2] > b[0] and b[3] > b[1]:
                found.append((txt or desc, ((b[0] + b[2]) // 2, (b[1] + b[3]) // 2)))
    if not found:
        return None
    for label in dismiss_labels:
        for lbl, pt in found:
            if lbl == label:
                return pt
    return found[0][1]
