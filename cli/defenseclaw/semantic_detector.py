# SPDX-License-Identifier: Apache-2.0
"""Serve a semantic classifier on the gateway's local Unix socket."""

import json
import os
import select
import signal
import socket
import socketserver
import stat
import time
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from types import FrameType
from typing import Protocol, cast

from defenseclaw.file_lock import locked_file_update

MAX_BYTES = 16 * 1024
MAX_WIRE_BYTES = 6 * MAX_BYTES + 256
MAX_TIMEOUT_MS = 3000


class SemanticDetector(Protocol):
    """Return a probability, or None when the input cannot be scored."""

    def score(self, text: str, deadline: float, disconnected: Callable[[], bool]) -> float | None:
        """Score before the monotonic deadline and cancel on disconnect."""
        ...


class SemanticRequestHandler(socketserver.StreamRequestHandler):
    """Read one bounded request and write one JSON response."""

    timeout = 3  # Bound socket I/O independently of the inference budget.

    def handle(self) -> None:
        try:
            score = self.read_score()
            if score is not None and not 0 <= score <= 1:
                score = None
        except Exception:
            # Malformed requests and inference failures are incomplete scans.
            score = None
        try:
            self.wfile.write(json.dumps({"score": score}, allow_nan=False).encode() + b"\n")
        except OSError:
            pass

    def read_score(self) -> float | None:
        line = self.rfile.readline(MAX_WIRE_BYTES + 1)
        if len(line) > MAX_WIRE_BYTES or not line.endswith(b"\n"):
            return None

        request = json.loads(line)
        text = request["text"]
        timeout_ms = request["timeout_ms"]
        if type(timeout_ms) is not int or timeout_ms <= 0:
            return None
        timeout_ms = min(timeout_ms, MAX_TIMEOUT_MS)
        if not isinstance(text, str) or len(text.encode("utf-8")) > MAX_BYTES:
            return None

        deadline = time.monotonic() + timeout_ms / 1000
        server = cast(SemanticServer, self.server)
        return server.detector.score(text, deadline, self.disconnected)

    def disconnected(self) -> bool:
        # The client sends exactly one request. Readability after it is EOF
        # or unexpected input. Either ends this scan.
        return bool(select.select([self.request], [], [], 0)[0])


class SemanticServer(socketserver.UnixStreamServer):
    """Run a single detector, one request at a time."""

    def __init__(self, path: Path, detector: SemanticDetector) -> None:
        self.detector = detector
        super().__init__(str(path), SemanticRequestHandler)


def stop_server(_signal: int, _frame: FrameType | None) -> None:
    """Let SIGTERM close the socket through the server's cleanup path."""
    raise KeyboardInterrupt


def remove_stale_socket(path: Path) -> None:
    """Reclaim an owned socket only when the kernel refuses a connection."""
    try:
        original = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(original.st_mode) or original.st_uid != os.geteuid():
        raise FileExistsError(f"Refusing to replace detector socket path: {path}")

    with socket.socket(socket.AF_UNIX) as probe:
        probe.settimeout(1)
        try:
            probe.connect(str(path))
        except ConnectionRefusedError:
            pass
        else:
            raise FileExistsError(f"Detector socket is already listening: {path}")
    if not os.path.samestat(original, path.lstat()):
        raise FileExistsError(f"Detector socket changed during startup: {path}")
    path.unlink()


def verify_detector_dir(parent: Path) -> None:
    """Verify the detector data directory is absolute, symlink-free, user-owned, and 0700."""
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        raise PermissionError("Detector directory requires POSIX ownership checks")
    parent_info = parent.lstat()
    if (
        not parent.is_absolute()
        or parent.resolve() != parent
        or not stat.S_ISDIR(parent_info.st_mode)
        or parent_info.st_uid != geteuid()
        or stat.S_IMODE(parent_info.st_mode) != 0o700
    ):
        raise PermissionError("Detector directory must be user-owned, private, and free of symlinks")


def serve_detector(socket_path: Path, detector: SemanticDetector) -> None:
    """Serve the detector until interrupted, with a same-user socket."""
    verify_detector_dir(socket_path.parent)
    previous_handler = signal.signal(signal.SIGTERM, stop_server)
    try:
        with locked_file_update(str(socket_path), timeout_seconds=0):
            remove_stale_socket(socket_path)
            mask = os.umask(0o177)
            try:
                server = SemanticServer(socket_path, detector)
            finally:
                os.umask(mask)

            with server:
                bound_socket = socket_path.lstat()
                try:
                    if bound_socket.st_uid != os.geteuid() or stat.S_IMODE(bound_socket.st_mode) != 0o600:
                        raise PermissionError("Detector socket must be user-owned and mode 0600")
                    server.serve_forever()
                except KeyboardInterrupt:
                    pass
                finally:
                    with suppress(FileNotFoundError):
                        if os.path.samestat(bound_socket, socket_path.lstat()):
                            socket_path.unlink()
    finally:
        signal.signal(signal.SIGTERM, previous_handler)
