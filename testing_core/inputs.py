import shlex

from .models import InputAction, InputKind, IntentCommandSpec
from .transport import require_non_empty
from .errors import PreconditionError


_KEY_ALIASES: dict[str, str] = {
    "home": "Home",
    "back": "Back",
    "power": "Power",
    "enter": "2054",
    "del": "2055",
    "delete": "2055",
    "backspace": "2055",
    "tab": "2049",
    "esc": "2070",
    "escape": "2070",
    "space": "2050",
    "up": "2012",
    "down": "2013",
    "left": "2014",
    "right": "2015",
}


def _build_raw_event_command(events: tuple[dict, ...]) -> str:
    cmds: list[str] = []
    for ev in events:
        if not isinstance(ev, dict):
            raise PreconditionError("perform_input", "raw event entry must be a dict")
        kind = str(ev.get("kind") or ev.get("op") or "").strip().lower()
        if kind in ("touch_down", "down", "d"):
            cmds.append(f"uinput -T -d {int(ev['x'])} {int(ev['y'])}")
        elif kind in ("touch_move", "move", "m"):
            cmds.append(f"uinput -T -m {int(ev['x'])} {int(ev['y'])}")
        elif kind in ("touch_up", "up", "u"):
            cmds.append(f"uinput -T -u {int(ev['x'])} {int(ev['y'])}")
        elif kind in ("touch_click", "click", "tap"):
            cmds.append(f"uinput -T -c {int(ev['x'])} {int(ev['y'])}")
        elif kind in ("key", "key_down", "key_up"):
            code = int(ev.get("code", ev.get("key", 0)))
            flag = "-d" if kind == "key_down" else ("-u" if kind == "key_up" else "-c")
            cmds.append(f"uinput -K {flag} {code}")
        elif kind in ("sleep", "delay", "wait"):
            ms = max(0, int(ev.get("ms", ev.get("duration_ms", 0))))
            if ms > 0:
                cmds.append(f"sleep {ms / 1000.0:.3f}")
        else:
            raise PreconditionError("perform_input", f"unsupported raw event: {ev!r}")
    if not cmds:
        raise PreconditionError("perform_input", "raw_events must not be empty")
    return " && ".join(cmds)


def _chunk_text(text: str, size: int = 40) -> list[str]:
    if not text:
        return []
    return [text[i : i + size] for i in range(0, len(text), size)]


def _build_ui_input_command(action: InputAction) -> str:
    k = action.kind
    if k == InputKind.CLICK:
        return f"uitest uiInput click {int(action.x)} {int(action.y)}"
    if k == InputKind.LONG_CLICK:
        return f"uitest uiInput longClick {int(action.x)} {int(action.y)}"
    if k == InputKind.SWIPE:
        vel = max(1, int(action.velocity))
        return (
            f"uitest uiInput swipe {int(action.x)} {int(action.y)} "
            f"{int(action.x2)} {int(action.y2)} {vel}"
        )
    if k == InputKind.BACK:
        return "uitest uiInput keyEvent Back"
    if k == InputKind.KEY:
        key_val = require_non_empty(action.key, "key", "perform_input")
        tokens = [
            shlex.quote(_KEY_ALIASES.get(tok.lower(), tok))
            for tok in key_val.strip().split()
        ]
        return "uitest uiInput keyEvent " + " ".join(tokens)
    if k in (InputKind.TEXT, InputKind.CLEAR_AND_TEXT):
        parts: list[str] = []
        tx = int(action.x)
        ty = int(action.y)
        if k == InputKind.CLEAR_AND_TEXT or action.clear:
            if tx > 0 or ty > 0:
                parts.append(f"uitest uiInput click {tx} {ty}")
            parts.append("uitest uiInput keyEvent Combine 2072 2000")
            parts.append("uitest uiInput keyEvent 2055")
        if action.text:
            for chunk in _chunk_text(action.text):
                parts.append(f"uitest uiInput inputText {tx} {ty} {shlex.quote(chunk)}")
        if not parts:
            parts.append(f"uitest uiInput click {tx} {ty}")
        return " && ".join(parts)
    if k == InputKind.RAW_EVENTS:
        return _build_raw_event_command(action.raw_events)
    raise PreconditionError("perform_input", f"unsupported input kind: {k!r}")


def _format_want_params(params: tuple[tuple[str, str, object], ...]) -> list[str]:
    out: list[str] = []
    for ptype, key, val in params:
        flag = ptype if ptype.startswith("--") else f"--{ptype}"
        if isinstance(val, bool):
            val_str = "true" if val else "false"
        else:
            val_str = str(val)
        out.extend([shlex.quote(flag), shlex.quote(key), shlex.quote(val_str)])
    return out


def intent_command(spec: IntentCommandSpec) -> str:
    kind = spec.kind.strip().lower()
    parts: list[str]
    if kind in ("ability", "aa_start"):
        parts = ["aa", "start"]
        if spec.bundle_name:
            parts.extend(["-b", shlex.quote(spec.bundle_name)])
        if spec.ability_name:
            parts.extend(["-a", shlex.quote(spec.ability_name)])
        if spec.module_name:
            parts.extend(["-m", shlex.quote(spec.module_name)])
        if spec.action:
            parts.extend(["-A", shlex.quote(spec.action)])
        if spec.uri:
            parts.extend(["-U", shlex.quote(spec.uri)])
        if spec.mime_type:
            parts.extend(["-t", shlex.quote(spec.mime_type)])
        for entity in spec.entities:
            parts.extend(["-e", shlex.quote(entity)])
        if spec.flags is not None:
            parts.extend(["-f", str(int(spec.flags))])
        parts.extend(_format_want_params(spec.params))
    elif kind in ("common_event", "cem_publish"):
        event_name = require_non_empty(spec.event_name, "event_name", "dispatch_intent")
        parts = ["cem", "publish", "-e", shlex.quote(event_name)]
        if spec.ordered:
            parts.append("-o")
        if spec.sticky:
            parts.append("-s")
        if spec.permission:
            parts.extend(["-p", shlex.quote(spec.permission)])
        parts.extend(_format_want_params(spec.params))
    else:
        raise PreconditionError("dispatch_intent", f"unsupported intent kind: {spec.kind!r}")
    return " ".join(parts)
