from __future__ import annotations

import importlib
import importlib.metadata
import json
import os
from pathlib import Path
from typing import Any, Callable, Mapping

from harmony_device_kit.contracts.capability import CapabilityTimeouts
from harmony_device_kit.contracts.device import DeviceProvider
from harmony_device_kit.contracts.errors import PreconditionError
from harmony_device_kit.kit import HarmonyKitProvider

PROVIDER_ENTRY_POINT_GROUP = "hmos.device_providers"
ENV_DEVICE_CONFIG = "HMOS_DEVICE_CONFIG"
ENV_DEVICE_TARGET = "HMOS_DEVICE_TARGET"


def list_registered_providers() -> dict[str, importlib.metadata.EntryPoint]:
    eps = importlib.metadata.entry_points()
    selected = eps.select(group=PROVIDER_ENTRY_POINT_GROUP)
    return {ep.name: ep for ep in selected}


def _resolve_factory(spec: str) -> Callable[[Mapping[str, Any]], DeviceProvider]:
    if ":" in spec:
        mod_name, attr_name = spec.split(":", 1)
        mod = importlib.import_module(mod_name)
        return getattr(mod, attr_name)
    eps = list_registered_providers()
    if spec not in eps:
        known = ", ".join(sorted(eps)) or "(none)"
        raise PreconditionError(
            "load_device_provider",
            f"unknown device provider {spec!r}; registered providers: {known}",
        )
    return eps[spec].load()


def load_device_provider(
    target: str | None = None,
    *,
    config_path: str | Path | None = None,
    provider_name: str | None = None,
    options: Mapping[str, Any] | None = None,
) -> DeviceProvider:
    cfg_file = config_path if config_path is not None else os.environ.get(ENV_DEVICE_CONFIG)
    resolved_provider = provider_name
    merged_options: dict[str, Any] = {}

    if cfg_file:
        path = Path(cfg_file).expanduser()
        if not path.is_file():
            raise PreconditionError("load_device_provider", f"device config file does not exist: {path}")
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PreconditionError("load_device_provider", f"invalid device config file {path}: {exc}") from exc
        if not isinstance(raw, dict):
            raise PreconditionError("load_device_provider", f"device config top-level must be a JSON object: {path}")

        target_name = target or os.environ.get(ENV_DEVICE_TARGET) or raw.get("default_target")
        targets = raw.get("targets") or {}
        if not isinstance(targets, dict):
            raise PreconditionError("load_device_provider", f"device config 'targets' must be an object: {path}")
        if resolved_provider is None:
            if not target_name or target_name not in targets:
                avail = ", ".join(sorted(str(k) for k in targets)) or "(none)"
                raise PreconditionError(
                    "load_device_provider",
                    f"target {target_name!r} not found in {path}; available: {avail}",
                )
            entry = targets[target_name]
            if not isinstance(entry, dict) or not entry.get("provider"):
                raise PreconditionError(
                    "load_device_provider",
                    f"target {target_name!r} in {path} must define 'provider'",
                )
            resolved_provider = str(entry["provider"])
            entry_opts = entry.get("options") or {}
            if not isinstance(entry_opts, dict):
                raise PreconditionError(
                    "load_device_provider",
                    f"target {target_name!r} options must be an object",
                )
            merged_options.update(entry_opts)
    elif resolved_provider is None:
        resolved_provider = target or os.environ.get(ENV_DEVICE_TARGET)
        if not resolved_provider:
            raise PreconditionError(
                "load_device_provider",
                "specify target, provider_name, HMOS_DEVICE_TARGET, or HMOS_DEVICE_CONFIG",
            )

    if options:
        merged_options.update(options)

    factory = _resolve_factory(resolved_provider)
    if hasattr(factory, "from_config") and callable(factory.from_config):
        provider = factory.from_config(merged_options)
    else:
        provider = factory(merged_options)
    if not isinstance(provider, DeviceProvider):
        raise PreconditionError(
            "load_device_provider",
            f"provider {resolved_provider!r} did not return a DeviceProvider",
        )
    return provider


def load_capability_provider(
    target: str | None = None,
    *,
    config_path: str | Path | None = None,
    provider_name: str | None = None,
    options: Mapping[str, Any] | None = None,
    timeouts: CapabilityTimeouts | None = None,
) -> HarmonyKitProvider:
    dev_provider = load_device_provider(
        target=target,
        config_path=config_path,
        provider_name=provider_name,
        options=options,
    )
    return HarmonyKitProvider(dev_provider, timeouts=timeouts)
