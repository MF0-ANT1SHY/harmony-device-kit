"""Unified HarmonyOS device pool with cross-process lease locking (emulators + real devices)."""

from __future__ import annotations

import fcntl
import os
import queue
import re
import shlex
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Callable, Optional, TypeVar

from harmony_device_kit.device import DEFAULT_REMOTE_HDC, HarmonyDevice

T = TypeVar("T")
R = TypeVar("R")

DEFAULT_LEASE_DIR = Path("/tmp/hdk-leases")


class DeviceLease:
    """Advisory file-lock lease preventing concurrent agents from colliding on the same device."""

    def __init__(self, target: str, lease_dir: Path = DEFAULT_LEASE_DIR):
        self.target = target
        self.lease_dir = lease_dir
        self._fd: Optional[int] = None

    @property
    def lock_path(self) -> Path:
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", self.target)
        return self.lease_dir / f"{safe}.lock"

    def try_acquire(self) -> bool:
        self.lease_dir.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o666)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._fd = fd
            return True
        except OSError:
            os.close(fd)
            return False

    def release(self) -> None:
        if self._fd is not None:
            try:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None

    def __enter__(self) -> DeviceLease:
        if not self.try_acquire():
            raise RuntimeError(f"Device {self.target} is already leased by another process")
        return self

    def __exit__(self, *args: object) -> None:
        self.release()


class DevicePool:
    """Manages a pool of healthy HarmonyOS KVM emulators and/or real USB devices."""

    def __init__(
        self,
        targets: Optional[list[str]] = None,
        ssh_host: Optional[str] = None,
        hdc_bin: str = DEFAULT_REMOTE_HDC,
        base_port: int = 17500,
        port_stride: int = 10,
        max_emulators: int = 20,
        use_leases: bool = False,
        device_factory: Optional[Callable[[str], HarmonyDevice]] = None,
    ):
        self.ssh_host = ssh_host
        self.hdc_bin = hdc_bin
        self.base_port = base_port
        self.port_stride = port_stride
        self.use_leases = use_leases
        self._device_factory = device_factory
        self.targets = targets if targets is not None else self.discover_healthy(max_emulators=max_emulators)

    def _make_device(self, target: str) -> HarmonyDevice:
        if self._device_factory is not None:
            return self._device_factory(target)
        return HarmonyDevice(target=target, ssh_host=self.ssh_host, hdc_bin=self.hdc_bin)

    def discover_usb_targets(self) -> list[str]:
        """List connected USB/TCP targets reported by `hdc list targets`."""
        cmd = f"{shlex.quote(self.hdc_bin)} list targets"
        full = ["ssh", "-o", "BatchMode=yes", self.ssh_host, cmd] if self.ssh_host else ["bash", "-c", cmd]
        try:
            proc = subprocess.run(full, capture_output=True, text=True, timeout=15)
        except Exception:
            return []
        targets: list[str] = []
        for line in proc.stdout.splitlines():
            t = line.strip()
            if t and t != "[Empty]" and not t.startswith("["):
                targets.append(t)
        return sorted(set(targets))

    def discover_healthy(
        self,
        max_emulators: int = 20,
        candidates: Optional[list[str]] = None,
    ) -> list[str]:
        """Probe candidate targets in parallel and return ready ones."""
        if candidates is None:
            candidates = [
                f"127.0.0.1:{self.base_port + i * self.port_stride}"
                for i in range(max_emulators)
            ]

        def _probe(t: str) -> Optional[str]:
            dev = self._make_device(t)
            try:
                return t if dev.is_ready() else None
            finally:
                dev.close()

        healthy: list[str] = []
        if not candidates:
            return healthy
        with ThreadPoolExecutor(max_workers=len(candidates)) as pool:
            for res in pool.map(_probe, candidates):
                if res:
                    healthy.append(res)
        return sorted(healthy)

    def map_parallel(
        self,
        items: list[T],
        worker_fn: Callable[[HarmonyDevice, T], R],
    ) -> list[tuple[T, R]]:
        """Execute `worker_fn(device, item)` across pooled devices in parallel with cleanup."""
        if not self.targets:
            raise RuntimeError("No healthy HarmonyOS devices available in pool")

        leases: list[DeviceLease] = []
        active_targets: list[str] = []
        for t in self.targets:
            if self.use_leases:
                lease = DeviceLease(t)
                if lease.try_acquire():
                    leases.append(lease)
                    active_targets.append(t)
            else:
                active_targets.append(t)

        if not active_targets:
            raise RuntimeError("All candidate HarmonyOS devices are currently leased")

        slot_q: queue.Queue[HarmonyDevice] = queue.Queue()
        for t in active_targets:
            slot_q.put(self._make_device(t))

        def _run_one(item: T) -> tuple[T, R]:
            dev = slot_q.get()
            try:
                return item, worker_fn(dev, item)
            finally:
                slot_q.put(dev)

        results: list[tuple[T, R]] = []
        try:
            with ThreadPoolExecutor(max_workers=len(active_targets)) as pool:
                futs = [pool.submit(_run_one, it) for it in items]
                for fut in as_completed(futs):
                    results.append(fut.result())
        finally:
            while not slot_q.empty():
                slot_q.get().close()
            for lease in leases:
                lease.release()
        return results
