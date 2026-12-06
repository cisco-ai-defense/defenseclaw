"""Standalone Windows deferred cleanup helper.

The CLI copies this standard-library-only file outside the managed virtual
environment before starting it. All paths arrive as JSON data. The only
shell text is the cmd.exe line that removes the folders holding this
helper's own Python once it exits (interpreter_dirs); those paths are
validated first and must hold no cmd.exe metacharacter.
"""

from __future__ import annotations

import ctypes
import errno
import json
import os
import re
import stat
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path

_ALLOWED_BINARIES = {
    "defenseclaw.cmd",
    # The installer's copy of the venv's launcher (GAP-2237).
    "defenseclaw.exe",
    "defenseclaw",
    "defenseclaw-gateway.exe",
    "defenseclaw-acp.exe",
    "defenseclaw-hook.exe",
    # The one-line install's Claude Code PreToolUse guard (GAP-2467).
    "defenseclaw-hook-guard.exe",
    "skill-scanner.cmd",
    "mcp-scanner.cmd",
    "defenseclaw-hook-state.json",
    # uv, when the installer put it there (see cmd_uninstall._UV_RECORD).
    "defenseclaw-uv.sha256",
    "uv.exe",
    "uvx.exe",
    "uvw.exe",
}
# A copy of an owned binary that a source install (install_publish; GAP-1929)
# or install.ps1 (<name>.old-<yyyyMMddTHHmmssfff>; GAP-1760) renamed aside
# while it ran.
_RETIRED_COPY_RE = re.compile(
    r"\.(?P<name>.+)\.source-install-old-[0-9a-f]+|(?P<aside>.+)\.old-[0-9]{8}T[0-9]{9}", re.IGNORECASE
)
_OWNERSHIP_MARKERS = {"config.yaml", "audit.db", ".env", "policies", "quarantine", ".venv"}
_LAUNCHER_UNWIND_GRACE_SECONDS = 1.0
# scripts/install.ps1 holds this folder in the data dir while it installs; it
# and "installer" and ".venv" are what a new install writes there (GAP-2149).
_INSTALL_LOCK = ".install.lock"
_NEW_INSTALL_ENTRIES = (_INSTALL_LOCK, "installer", ".venv")
_LAUNCHER_WAIT_SECONDS = 15.0
# An interactive cmd.exe that ran the shim stays open; do not wait long on it.
_SHIM_SHELL_WAIT_SECONDS = 5.0
_MAX_LAUNCHER_DEPTH = 4
# A .cmd shim is one command line; a far larger file is not the installer's.
_SHIM_MAX_BYTES = 16_384
# cmd.exe would interpret these in a path (paths cannot hold a quote anyway).
_CMD_METACHARACTERS = set('"%!^&|<>()')
# PowerShell expands these inside a double-quoted string, and reads the curly
# double quotes as quotes.
_POWERSHELL_DOUBLE_QUOTED_SPECIAL = set('$`"\u201c\u201d\u201e')


class _ProcessEntry(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


def _kernel32():
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = (
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    )
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    kernel32.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.CreateToolhelp32Snapshot.argtypes = (wintypes.DWORD, wintypes.DWORD)
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = (wintypes.HANDLE, ctypes.POINTER(_ProcessEntry))
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = (wintypes.HANDLE, ctypes.POINTER(_ProcessEntry))
    kernel32.Process32NextW.restype = wintypes.BOOL
    return kernel32


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def _is_reparse(path: str) -> bool:
    if os.path.islink(path):
        return True
    try:
        attributes = getattr(os.lstat(path), "st_file_attributes", 0)
    except OSError:
        return False
    return bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def _validate_root(path: str, label: str) -> str:
    root = _norm(path)
    if not os.path.isabs(path) or Path(root).anchor == root:
        raise ValueError(f"unsafe {label}: {path}")
    if os.path.lexists(root) and _is_reparse(root):
        raise ValueError(f"{label} is a symlink or reparse point: {path}")
    candidate = Path(root)
    while str(candidate) != candidate.anchor:
        if os.path.lexists(candidate) and _is_reparse(str(candidate)):
            raise ValueError(f"reparse-point ancestor for {label}: {candidate}")
        candidate = candidate.parent
    return root


def _shim_encodings() -> list[str]:
    """The encodings a .cmd shim may be in: UTF-8, then the OEM and ANSI code pages.

    install.ps1 writes its shims in the OEM code page, the one cmd.exe reads
    them in; a shim written by hand or by another tool is often UTF-8 or ANSI.
    """
    encodings = ["utf-8-sig"]
    if hasattr(ctypes, "WinDLL"):  # The code pages come from the Windows API.
        kernel32 = ctypes.WinDLL("kernel32")
        encodings.extend(f"cp{page}" for page in (kernel32.GetOEMCP(), kernel32.GetACP()))
    return encodings


def shim_runs(path: str, executable: str) -> bool:
    """Report whether the .cmd shim runs an owned CLI launcher with its arguments.

    The CLI uses this check too. A non-ASCII profile path is encoded
    differently in each code page (install.ps1 writes "\u00e9" as byte 0x82
    in code page 850, which is not valid UTF-8; GAP-0751), so each candidate
    decoding is tried. A byte a code page cannot decode becomes U+FFFD, which
    no path holds: a decoding problem is a mismatch, never an error. Raises
    OSError when the file cannot be read and ValueError when it is oversized.
    """
    with open(path, "rb") as stream:
        data = stream.read(_SHIM_MAX_BYTES + 1)
    if len(data) > _SHIM_MAX_BYTES:
        raise ValueError("Windows CLI shim is oversized")
    invocations = (
        f'"{executable}" %*'.lower(),  # Earlier installer releases.
        f'"{os.path.join(os.path.dirname(path), "defenseclaw.exe")}" %*'.lower(),
    )
    for encoding in _shim_encodings():
        try:
            text = data.decode(encoding, errors="replace")
        except LookupError:
            continue
        lines = text.splitlines()
        if len(lines) == 2 and lines[0].lower() == "@echo off" and lines[1].lower() in invocations:
            return True
    return False


def _validate_plan(plan: dict[str, object]) -> tuple[str, str, list[str]]:
    install_root = _validate_root(str(plan["install_root"]), "install root")
    data_dir = _validate_root(str(plan["data_dir"]), "data root")
    managed_venv = _norm(str(plan["managed_venv"]))
    if managed_venv != _norm(os.path.join(data_dir, ".venv")):
        raise ValueError("managed runtime is not the exact data-root .venv")
    if os.path.lexists(managed_venv) and _is_reparse(managed_venv):
        raise ValueError("managed runtime is a symlink or reparse point")
    protected_paths = {_norm(str(path)) for path in plan.get("protected_paths", [])}
    if data_dir in protected_paths:
        raise ValueError(f"refusing protected data root: {data_dir}")
    try:
        common = os.path.commonpath((data_dir, install_root))
        overlap = common in {data_dir, install_root}
    except ValueError:
        overlap = False
    if overlap:
        raise ValueError("data root overlaps the binary install root")
    if (
        bool(plan.get("remove_data_dir"))
        and os.path.isdir(data_dir)
        and not any(
            os.path.exists(os.path.join(data_dir, marker)) and not _is_reparse(os.path.join(data_dir, marker))
            for marker in _OWNERSHIP_MARKERS
        )
    ):
        raise ValueError("data root has no DefenseClaw ownership marker")
    targets: list[str] = []
    for raw in plan.get("binary_targets", []):
        target = _norm(str(raw))
        name = os.path.basename(target).lower()
        retired = _RETIRED_COPY_RE.fullmatch(name)
        owned = name in _ALLOWED_BINARIES or (
            retired is not None and (retired.group("name") or retired.group("aside")) in _ALLOWED_BINARIES
        )
        if not owned or os.path.dirname(target) != install_root:
            raise ValueError(f"binary target is not product-owned: {raw}")
        if os.path.lexists(target) and _is_reparse(target):
            raise ValueError(f"binary target is a symlink or reparse point: {raw}")
        targets.append(target)
    existing = [target for target in targets if os.path.lexists(target)]
    if existing:
        shim = os.path.join(install_root, "defenseclaw.cmd")
        if not os.path.isfile(shim) or _is_reparse(shim):
            raise ValueError("installer-owned defenseclaw.cmd shim is missing")
        if not shim_runs(shim, os.path.join(managed_venv, "Scripts", "defenseclaw.exe")):
            raise ValueError("Windows CLI shim targets an unrelated runtime")
    targets.sort(key=lambda target: os.path.basename(target).lower() == "defenseclaw.cmd")
    return install_root, data_dir, targets


def _open_parent(plan: dict[str, object]) -> int:
    process_id = int(plan["parent_pid"])
    expected_image = _norm(str(plan["parent_executable"]))
    kernel32 = _kernel32()
    handle = kernel32.OpenProcess(0x00100000 | 0x1000, False, process_id)
    if not handle:
        raise OSError(ctypes.get_last_error(), "could not open uninstall parent process")
    size = wintypes.DWORD(32768)
    image = ctypes.create_unicode_buffer(size.value)
    if not kernel32.QueryFullProcessImageNameW(handle, 0, image, ctypes.byref(size)):
        kernel32.CloseHandle(handle)
        raise OSError(ctypes.get_last_error(), "could not identify uninstall parent process")
    if _norm(image.value) != expected_image:
        kernel32.CloseHandle(handle)
        raise ValueError(
            f"uninstall parent process identity changed: expected {expected_image}, got {_norm(image.value)}"
        )
    return handle


def _parent_pids(kernel32) -> dict[int, int]:
    snapshot = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
    if not snapshot or snapshot == ctypes.c_void_p(-1).value:
        return {}
    parents: dict[int, int] = {}
    try:
        entry = _ProcessEntry()
        entry.dwSize = ctypes.sizeof(_ProcessEntry)
        more = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while more:
            parents[int(entry.th32ProcessID)] = int(entry.th32ParentProcessID)
            more = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return parents


def _open_launchers(plan: dict[str, object]) -> list[tuple[int, float]]:
    """Open the managed-runtime launchers waiting on the uninstall CLI.

    defenseclaw.cmd runs the installer's defenseclaw.exe, which starts the
    managed runtime. The runtime can start the venv's python.exe launcher,
    which starts the base interpreter. cmd.exe reads the
    rest of the shim only after the outermost launcher returns, and that can
    be well after the base interpreter exits. Deleting the shim earlier ends a
    successful uninstall with "The batch file cannot be found" and exit 1.
    Ancestors whose image lives in the managed runtime's Scripts folder are
    opened, then the cmd.exe running the shim (a shorter wait, since an
    interactive prompt stays open); the walk stops at any other process.
    PowerShell and cmd.exe can also start the installer's defenseclaw.exe
    directly. The walk continues through it to find a cmd.exe that may still
    be reading the shim; any other parent ends the walk.
    Each entry is (handle, seconds to wait at most).
    """
    kernel32 = _kernel32()
    scripts = _norm(os.path.join(str(plan["managed_venv"]), "Scripts")) + os.sep
    cli_launcher = _norm(os.path.join(str(plan["install_root"]), "defenseclaw.exe"))
    parents = _parent_pids(kernel32)
    handles: list[tuple[int, float]] = []
    process_id = parents.get(int(plan["parent_pid"]), 0)
    for _ in range(_MAX_LAUNCHER_DEPTH):
        if not process_id:
            break
        handle = kernel32.OpenProcess(0x00100000 | 0x1000, False, process_id)
        if not handle:
            break
        size = wintypes.DWORD(32768)
        image = ctypes.create_unicode_buffer(size.value)
        if not kernel32.QueryFullProcessImageNameW(handle, 0, image, ctypes.byref(size)):
            kernel32.CloseHandle(handle)
            break
        if _norm(image.value).startswith(scripts):
            handles.append((handle, _LAUNCHER_WAIT_SECONDS))
            process_id = parents.get(process_id, 0)
            continue
        if _norm(image.value) == cli_launcher:
            handles.append((handle, _LAUNCHER_WAIT_SECONDS))
            process_id = parents.get(process_id, 0)
            continue
        if handles and os.path.basename(_norm(image.value)) == "cmd.exe":
            handles.append((handle, _SHIM_SHELL_WAIT_SECONDS))
        else:
            kernel32.CloseHandle(handle)
        break
    return handles


def _wait_launchers(kernel32, launchers: list[tuple[int, float]]) -> None:
    """Bound the launcher wait, then give a shim's shell its own resume window."""
    started = time.monotonic()
    for handle, limit in launchers:
        if limit == _SHIM_SHELL_WAIT_SECONDS:
            started = time.monotonic()
        remaining = max(0, int((started + limit - time.monotonic()) * 1000))
        kernel32.WaitForSingleObject(handle, remaining)


def _interpreter_dirs(plan: dict[str, object], data_dir: str) -> list[str]:
    """Validate the folders that hold this helper's own Python.

    Each is the data dir's .uv folder or a uv "python" folder, holds
    sys.executable, is reached through no link or junction, and has no
    cmd.exe metacharacter.
    """
    executable = _norm(os.path.realpath(sys.executable))
    dirs: list[str] = []
    for raw in plan.get("interpreter_dirs", []) or []:
        path = _validate_root(str(raw), "interpreter folder")
        name = os.path.basename(path)
        allowed = path == _norm(os.path.join(data_dir, ".uv")) or (
            name == "python" and os.path.basename(os.path.dirname(path)) == "uv"
        )
        holds = _contains(path, executable)
        if not allowed or not holds or _CMD_METACHARACTERS & set(path) or not os.path.isdir(path):
            raise ValueError(f"interpreter folder is not the helper's uv Python: {raw}")
        dirs.append(path)
    return dirs


_EMPTY_DIR_RD_TRIES = 30
# rd /s of a renamed folder: a file Defender or another reader still holds
# open stays delete-pending, so its parent folders stay and the first rd
# leaves a chain of empty folders behind (GAP-2233). About 2 s per try.
_TREE_RD_TRIES = 15
_LOCK_CLOCK_SLACK_SECONDS = 0.5
# The waits of one removal retry loop (_retry). A file removal waits 10 s for
# its holder to let go. The data folder waits a minute: a folder that a
# terminal, File Explorer or an agent still has open stays held until that
# program lets go, and the 10 s wait left the whole data folder behind
# (cowork-1-0-8 GAP-0058), while the CLI had already told the user which
# folders were held (held_folders).
_FILE_RETRY_DELAYS = (0.125,) * 80
_DATA_RETRY_DELAYS = _FILE_RETRY_DELAYS + (1.0,) * 50
# The Windows errors of a file or folder another program holds.
_ERROR_ACCESS_DENIED = 5
_ERROR_SHARING_VIOLATION = 32
_ERROR_LOCK_VIOLATION = 33
_ERROR_DIR_NOT_EMPTY = 145
# held_folders: open a folder for delete, as rmdir does, with full sharing.
_DELETE = 0x00010000
_FILE_SHARE_ALL = 0x00000007
_OPEN_EXISTING = 3
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_HELD_FOLDERS_MAX_SCANNED = 2000
# denied_entries: at most this many files and folders are opened.
_DENIED_ENTRIES_MAX_PROBED = 20000


class _SupersededError(Exception):
    """A new install started in the data dir; the cleanup must not touch it."""


class _DataFolderReplacedError(Exception):
    """The data folder at the planned path is not the one the first check approved.

    Not an OSError or ValueError, so _retry does not wait it out: the cleanup
    stops at once and removes nothing more.
    """


def _superseded_detail(data_dir: str) -> str:
    return (
        f"a new DefenseClaw install started in {data_dir} before this cleanup finished, so the cleanup "
        "stopped and left that folder and its launchers to the new install; nothing needs to be removed by hand"
    )


def _check_not_superseded(data_dir: str, since: float) -> None:
    """Stop before deleting anything once an installer holds its lock in data_dir (GAP-2149).

    A lock older than this helper is a leftover, not a new install. NTFS
    stamps file times from the coarse system clock (one ~16 ms tick behind
    time.time()), so a lock taken just after the helper started can look a
    little older; _LOCK_CLOCK_SLACK_SECONDS absorbs that.
    """
    try:
        changed = os.lstat(os.path.join(data_dir, _INSTALL_LOCK)).st_mtime
    except OSError:
        return
    if changed >= since - _LOCK_CLOCK_SLACK_SECONDS:
        raise _SupersededError(_superseded_detail(data_dir))


def _result_step(status_path: str, gone: list[str], data_dir: str = "") -> str:
    """cmd.exe step that writes the uninstall result once the after-exit removal ran.

    It says failed with the first folder in gone that is still there, else
    succeeded (GAP-1960). By then the helper had emptied data_dir, so an
    installer's entry in it means a new install now owns it: superseded, not
    "remove it by hand" (GAP-2149).
    """
    step = f'(echo {{"status": "succeeded"}}>"{status_path}")'
    for path in reversed(gone):
        detail = json.dumps(f"could not remove {path}; remove it by hand")
        step = f'(if exist "{path}" (echo {{"status": "failed", "detail": {detail}}}>"{status_path}") else {step})'
    if data_dir:
        detail = json.dumps(_superseded_detail(data_dir))
        for name in reversed(_NEW_INSTALL_ENTRIES):
            marker = os.path.join(data_dir, name)
            step = (
                f'(if exist "{marker}" (echo {{"status": "superseded", "detail": {detail}}}>"{status_path}") '
                f"else {step})"
            )
    return step


def _remove_after_exit(
    dirs: list[str],
    empty_dirs: list[str],
    *,
    status_path: str = "",
    gone: list[str] | None = None,
    data_dir: str = "",
) -> bool:
    """Start cmd.exe to remove dirs (and then empty_dirs, if empty) after this process exits.

    rd /s does not follow junctions, and rd without /s removes only an
    empty folder. With status_path, cmd.exe then writes the result there:
    failed if a dir, its renamed copy or a folder in gone is still there.
    Returns whether it will write that result.
    """
    if not dirs:
        return False
    must_go: list[str] = []
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    cmd = os.path.join(system_root, "System32", "cmd.exe")
    steps = ["ping -n 4 127.0.0.1 >nul"]
    for path in dirs:
        # Rename first, then delete the renamed folder: the rename is instant,
        # so a reinstall that recreates the folder while rd still runs keeps
        # its new files (GAP-1647). A program that holds a folder inside it
        # open without delete sharing (a scanner, or a process whose current
        # folder it is) makes both the rename and rd fail until it lets go,
        # and one rd left a chain of empty folders and "remove it by hand"
        # (GAP-2233): so the rename and the rd of the renamed copy are retried
        # (no new install can own the copy). Only when the rename never
        # succeeds is the folder removed in place, once, as before.
        tombstone_name = f"{os.path.basename(path)}.dc-removed-{os.urandom(4).hex()}"
        tombstone = os.path.join(os.path.dirname(path), tombstone_name)
        must_go.extend((path, tombstone))
        steps.append(
            f'(for /l %i in (1,1,{_TREE_RD_TRIES}) do if not exist "{tombstone}" if exist "{path}" '
            f'(ren "{path}" "{tombstone_name}" 2>nul || ping -n 3 127.0.0.1 >nul))'
            # Parenthesize the if: cmd would run a trailing "& next step" only
            # in the else branch.
            f' & (if exist "{tombstone}" (for /l %i in (1,1,{_TREE_RD_TRIES}) do if exist "{tombstone}" '
            f'(rd /s /q "{tombstone}" 2>nul & if exist "{tombstone}" ping -n 3 127.0.0.1 >nul)) '
            f'else (rd /s /q "{path}"))'
        )
    # Retry the empty-folder rd: Defender or another reader can hold a deleted
    # file open, so the tombstone stays delete-pending for a few seconds and the
    # first rd sees a non-empty folder (GAP-1728). rd without /s still keeps a
    # folder that has real content.
    steps.extend(
        f'(for /l %i in (1,1,{_EMPTY_DIR_RD_TRIES}) do if exist "{path}" '
        f'(rd "{path}" 2>nul || ping -n 3 127.0.0.1 >nul))'
        for path in empty_dirs
        if not _CMD_METACHARACTERS & set(path)
    )
    must_go.extend(gone or [])
    writes_result = bool(status_path) and not _CMD_METACHARACTERS & set(status_path + "".join(must_go) + data_dir)
    if writes_result:
        steps.append(_result_step(status_path, must_go, data_dir))
    command = " & ".join(steps)
    flags = (
        getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        | getattr(subprocess, "DETACHED_PROCESS", 0)
        | getattr(subprocess, "CREATE_NO_WINDOW", 0)
    )
    subprocess.Popen(
        f'"{cmd}" /d /q /s /c "{command}"',
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        creationflags=flags,
        cwd=system_root,
    )
    return writes_result


_FILE_ATTRIBUTE_READONLY = 0x1
_FILE_ATTRIBUTE_NORMAL = 0x80
_FILE_READ_ATTRIBUTES = 0x0080
_FILE_WRITE_ATTRIBUTES = 0x0100
_FILE_BASIC_INFO_CLASS = 0
_FILE_DISPOSITION_INFO_EX_CLASS = 21
_FILE_DISPOSITION_FLAG_DELETE = 0x1
_FILE_DISPOSITION_FLAG_POSIX_SEMANTICS = 0x2
_FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE = 0x10
# FileDispositionInfoEx with these flags: Windows 10 1809 / Server 2019 (build 17763) on, on NTFS.
_DISPOSITION_EX_MIN_BUILD = 17763
# What an older Windows or another file system answers to FileDispositionInfoEx:
# ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, ERROR_INVALID_PARAMETER, ERROR_INVALID_LEVEL.
_DISPOSITION_EX_UNSUPPORTED = frozenset({1, 50, 87, 124})
_READONLY_DELETED = "deleted"
_READONLY_NOT_SET = "not-readonly"
_READONLY_UNSUPPORTED = "unsupported"
_READONLY_REFUSED = "refused"


class _FileBasicInfo(ctypes.Structure):
    # A time of 0 leaves that time unchanged.
    _fields_ = [
        ("CreationTime", ctypes.c_int64),
        ("LastAccessTime", ctypes.c_int64),
        ("LastWriteTime", ctypes.c_int64),
        ("ChangeTime", ctypes.c_int64),
        ("FileAttributes", wintypes.DWORD),
    ]


class _ByHandleFileInformation(ctypes.Structure):
    _fields_ = [
        ("FileAttributes", wintypes.DWORD),
        ("CreationTime", wintypes.FILETIME),
        ("LastAccessTime", wintypes.FILETIME),
        ("LastWriteTime", wintypes.FILETIME),
        ("VolumeSerialNumber", wintypes.DWORD),
        ("FileSizeHigh", wintypes.DWORD),
        ("FileSizeLow", wintypes.DWORD),
        ("NumberOfLinks", wintypes.DWORD),
        ("FileIndexHigh", wintypes.DWORD),
        ("FileIndexLow", wintypes.DWORD),
    ]


def _file_attributes(path: str) -> int:
    """The Windows attributes of path itself (a link or junction is not followed); 0 off Windows."""
    try:
        return int(getattr(os.lstat(path), "st_file_attributes", 0))
    except OSError:
        return 0


def _file_kernel32():
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.argtypes = (
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    )
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.GetFileInformationByHandle.argtypes = (wintypes.HANDLE, wintypes.LPVOID)
    kernel32.GetFileInformationByHandle.restype = wintypes.BOOL
    kernel32.SetFileInformationByHandle.argtypes = (wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD)
    kernel32.SetFileInformationByHandle.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel32.CloseHandle.restype = wintypes.BOOL
    return kernel32


def _open_no_follow(kernel32, path: str, access: int):
    """A handle to path itself: a link or junction is opened, never its target; None if refused."""
    handle = kernel32.CreateFileW(
        path,
        access,
        _FILE_SHARE_ALL,
        None,
        _OPEN_EXISTING,
        _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle is None or handle == _INVALID_HANDLE_VALUE:
        return None
    return handle


def _handle_information(kernel32, handle) -> _ByHandleFileInformation | None:
    info = _ByHandleFileInformation()
    if not kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
        return None
    return info


def _delete_readonly_entry(path: str) -> str:
    """Delete a ReadOnly path itself through one handle, leaving every attribute as it is (GAP-1609).

    The handle does not follow a link or junction, and FileDispositionInfoEx
    with IGNORE_READONLY_ATTRIBUTE removes this name without clearing
    ReadOnly. So a hard link to a file outside the tree goes and the outside
    file keeps its ReadOnly attribute and its content; nothing is opened by
    path again between the check and the delete. One of _READONLY_DELETED,
    _READONLY_NOT_SET (path itself is not ReadOnly), _READONLY_UNSUPPORTED
    (Windows before 1809 or a file system without it) or _READONLY_REFUSED.
    """
    kernel32 = _file_kernel32()
    handle = _open_no_follow(kernel32, path, _DELETE | _FILE_READ_ATTRIBUTES)
    if handle is None:
        return _READONLY_REFUSED
    try:
        info = _handle_information(kernel32, handle)
        if info is None:
            return _READONLY_REFUSED
        if not info.FileAttributes & _FILE_ATTRIBUTE_READONLY:
            return _READONLY_NOT_SET
        flags = wintypes.DWORD(
            _FILE_DISPOSITION_FLAG_DELETE
            | _FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | _FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE
        )
        if kernel32.SetFileInformationByHandle(
            handle, _FILE_DISPOSITION_INFO_EX_CLASS, ctypes.byref(flags), ctypes.sizeof(flags)
        ):
            return _READONLY_DELETED
        if ctypes.get_last_error() in _DISPOSITION_EX_UNSUPPORTED:
            return _READONLY_UNSUPPORTED
        return _READONLY_REFUSED
    finally:
        # A POSIX delete takes the name away when this handle closes.
        kernel32.CloseHandle(handle)


def _clear_readonly_attribute(path: str) -> bool:
    """Clear ReadOnly on path itself, through a handle that does not follow a link or junction.

    A file with more than one name (a hard link) is left as it is: its
    attributes are shared with the other names, which may be outside the
    trees uninstall removes, so it stays and the caller reports it.
    """
    kernel32 = _file_kernel32()
    handle = _open_no_follow(kernel32, path, _FILE_READ_ATTRIBUTES | _FILE_WRITE_ATTRIBUTES)
    if handle is None:
        return False
    try:
        current = _handle_information(kernel32, handle)
        if current is None or not current.FileAttributes & _FILE_ATTRIBUTE_READONLY:
            return False
        if current.NumberOfLinks > 1:
            return False
        # Attributes of 0 would mean "unchanged"; NORMAL is the "none" value.
        cleared = (current.FileAttributes & ~_FILE_ATTRIBUTE_READONLY) or _FILE_ATTRIBUTE_NORMAL
        info = _FileBasicInfo(0, 0, 0, 0, cleared)
        return bool(
            kernel32.SetFileInformationByHandle(handle, _FILE_BASIC_INFO_CLASS, ctypes.byref(info), ctypes.sizeof(info))
        )
    finally:
        kernel32.CloseHandle(handle)


def _link_count(path: str) -> int:
    """How many names (hard links) the file path itself has; 1 when it cannot be read."""
    kernel32 = _file_kernel32()
    handle = _open_no_follow(kernel32, path, _FILE_READ_ATTRIBUTES)
    if handle is None:
        return 1
    try:
        info = _handle_information(kernel32, handle)
        return int(info.NumberOfLinks) if info is not None else 1
    finally:
        kernel32.CloseHandle(handle)


def _readonly_delete_by_handle_expected() -> bool:
    """Whether this Windows deletes a ReadOnly entry through its handle (1809 / Server 2019 on)."""
    getwindowsversion = getattr(sys, "getwindowsversion", None)
    if sys.platform != "win32" or getwindowsversion is None:
        return False
    return getwindowsversion().build >= _DISPOSITION_EX_MIN_BUILD


def clear_readonly(path: str) -> bool:
    """Clear the ReadOnly attribute of path itself; whether it was set and is cleared now (GAP-1609).

    The fallback where Windows cannot delete a ReadOnly entry through its
    handle (remove_refused_readonly). The attribute of a link or junction is
    cleared on the link itself; its target is never opened. A file with
    another name (a hard link) is never changed: that name may be outside.
    Off Windows nothing is set.
    """
    if not _file_attributes(path) & _FILE_ATTRIBUTE_READONLY:
        return False
    return _clear_readonly_attribute(path)


def remove_refused_readonly(path: str, remove, error: OSError) -> bool:
    """After Windows refused remove(path): remove a ReadOnly path itself; whether it went (GAP-1609).

    Windows refuses to delete a ReadOnly file or folder with "Access is
    denied". Git writes its objects ReadOnly, and a rollback keeps git
    folders under backups, so the deferred cleanup failed on them and the
    whole data folder stayed (.env with the API keys, device.key). Only an
    access-denied refusal of an entry that really is ReadOnly is retried, at
    most once: through one no-follow handle that deletes the name and leaves
    the attribute as it is; where Windows cannot do that, by clearing ReadOnly
    on the entry itself (never on a file with another name) and calling
    remove(path) again. False means nothing changed and the refusal stands.
    The callers pass only the entries of the trees uninstall removes.
    Off Windows nothing is ever ReadOnly here.
    """
    if getattr(error, "winerror", _ERROR_ACCESS_DENIED) != _ERROR_ACCESS_DENIED:
        return False
    if not _file_attributes(path) & _FILE_ATTRIBUTE_READONLY:
        return False
    outcome = _delete_readonly_entry(path)
    if outcome == _READONLY_DELETED:
        return True
    if outcome != _READONLY_UNSUPPORTED or not _clear_readonly_attribute(path):
        return False
    remove(path)
    return True


def remove_clearing_readonly(path: str, remove) -> None:
    """remove(path) (os.unlink or os.rmdir); a ReadOnly path refused that way still goes (GAP-1609)."""
    try:
        remove(path)
    except PermissionError as error:
        if not remove_refused_readonly(path, remove, error):
            raise


def _removal_pass(name: str, marker_names: set[str]) -> int:
    """0: other entries, 1: ownership markers, 2: the virtual environment the launchers run."""
    if name not in marker_names:
        return 0
    return 2 if name == ".venv" else 1


def _stat_is_reparse(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    )


def _long_path(path: str) -> str:
    """Use the Win32 extended-length form for an absolute removal path."""
    if os.name != "nt":
        return path
    absolute = os.path.abspath(path)
    if absolute.startswith("\\\\?\\"):
        return absolute
    if absolute.startswith("\\\\"):
        return "\\\\?\\UNC\\" + absolute[2:]
    return "\\\\?\\" + absolute


def _set_venv_aside(path: str) -> str:
    """Rename the virtual environment to a tombstone beside it; return the tombstone (GAP-2624).

    Windows refuses to rename a folder while a program holds a file in it
    open, so a held file leaves the venv whole and the launchers still run
    it. Removed file by file, a held file in .venv\\Lib stopped the walk after
    the packages listed before it, and the launchers ran a broken CLI.
    """
    for _ in range(32):
        # Keep the name no longer than .venv, even when long paths are disabled.
        tombstone = os.path.join(os.path.dirname(path), f".v{os.urandom(2).hex()[:3]}")
        if os.path.lexists(_long_path(tombstone)):
            continue
        try:
            os.rename(_long_path(path), _long_path(tombstone))
        except FileExistsError:
            continue
        return tombstone
    raise FileExistsError("could not choose an unused virtual environment tombstone", path)


def _check_same_folder(path: str, identity: tuple[int, int], label: str) -> None:
    """Stop unless path is still the folder identity names, reached as no link or junction (GAP-2621).

    identity is (volume serial, file id). Every entry is removed by its path
    inside the folder, so a folder swapped for a link, a junction or another
    folder between two entries would send every later removal there. Raises
    FileNotFoundError when the folder is gone.
    """
    now = os.lstat(_long_path(path))
    if (now.st_dev, now.st_ino) != identity or _stat_is_reparse(now):
        raise _DataFolderReplacedError(f"{label} {path} was replaced while it was being removed: stopped")


def _remove_tree(
    path: str,
    *,
    marker_names: set[str] | None = None,
    skip: set[str] | None = None,
    identity: tuple[int, int] | None = None,
    label: str = "the folder",
) -> None:
    """Remove a tree without traversing a reparse-point entry.

    The paths in skip (normalized) stay, and so does each folder above them.
    A ReadOnly entry loses the attribute first (GAP-1609). With marker_names,
    the other entries go first, then the markers, then .venv, renamed aside
    whole first (_set_venv_aside): a removal that stops earlier leaves the
    CLI the launchers run (GAP-2574). Before every
    entry, and before the folder itself, the folder must still be the one
    with identity (the one it is now, without it): _check_same_folder.
    """
    info = os.lstat(_long_path(path))
    if _stat_is_reparse(info):
        raise ValueError(f"refusing reparse-point data root: {path}")
    if identity is None:
        identity = (info.st_dev, info.st_ino)
    _check_same_folder(path, identity, label)
    with os.scandir(_long_path(path)) as entries:
        children = list(entries)
    marker_names = marker_names or set()
    skip = skip or set()
    if _norm(path) in skip:
        return
    for removal_pass in (0, 1, 2):
        for entry in children:
            if _removal_pass(entry.name, marker_names) != removal_pass:
                continue
            child = os.path.join(path, entry.name)
            if _norm(child) in skip:
                continue
            _check_same_folder(path, identity, label)
            child_io = _long_path(child)
            try:
                if _is_reparse(child_io):
                    if entry.is_dir(follow_symlinks=False):
                        remove_clearing_readonly(child_io, os.rmdir)
                    else:
                        remove_clearing_readonly(child_io, os.unlink)
                elif removal_pass == 2 and entry.is_dir(follow_symlinks=False):
                    _remove_tree(_set_venv_aside(child), skip=skip)
                elif entry.is_dir(follow_symlinks=False):
                    _remove_tree(child, skip=skip)
                else:
                    remove_clearing_readonly(child_io, os.unlink)
            except FileNotFoundError:
                # A long-path error can also be FileNotFoundError. Only an
                # entry absent through the extended-length path has vanished.
                try:
                    os.lstat(child_io)
                except FileNotFoundError:
                    pass
                else:
                    raise
                continue
    if any(_contains(_norm(path), kept) for kept in skip):
        return
    _check_same_folder(path, identity, label)
    remove_clearing_readonly(_long_path(path), os.rmdir)


def _contains(parent: str, child: str) -> bool:
    try:
        return os.path.commonpath((parent, child)) == parent
    except ValueError:
        return False


def _retry(action, description: str, delays: tuple[float, ...] = _FILE_RETRY_DELAYS) -> None:
    last_error: Exception | None = None
    for delay in delays:
        try:
            action()
            return
        except FileNotFoundError:
            return
        except (OSError, ValueError) as exc:
            last_error = exc
            time.sleep(delay)
    waited = round(sum(delays))
    raise OSError(f"{description} failed after waiting {waited} s for file release: {last_error}") from last_error


def _held_reason(error: BaseException | None) -> tuple[str, str]:
    """Say why a path could not go, and what to do, from its OSError (GAP-0058).

    Every error that named a path read "is in use by another program", also
    an access denial, so the result could send the user to close a program
    that did not exist. The Windows error decides; an error without one (a
    test double, or not from Windows) keeps the in-use wording.
    """
    winerror = getattr(error, "winerror", None)
    code = getattr(error, "errno", None)
    if winerror in (_ERROR_SHARING_VIOLATION, _ERROR_LOCK_VIOLATION) or (
        winerror is None and code in (errno.EACCES, errno.EPERM, errno.EBUSY)
    ):
        return "is in use by another program", "Close that program"
    if winerror == _ERROR_DIR_NOT_EMPTY or (winerror is None and code == errno.ENOTEMPTY):
        return "is not empty: a program is still writing in it", "Close that program"
    if winerror == _ERROR_ACCESS_DENIED:
        held = getattr(error, "filename", None)
        if held and not _delete_denied(str(held)):
            # Windows refuses to delete a program file a running process
            # loaded (a native module) with access denied too, though this
            # account may delete it: it is in use, and an elevated prompt
            # could not remove it either.
            return "is in use by another program", "Close that program"
        return (
            "cannot be removed by your account (Windows denied access)",
            "Remove it from an elevated prompt, or give your account full control of it",
        )
    reason = getattr(error, "strerror", None) or str(error)
    return f"could not be removed ({reason})", "Fix that"


def _walk_folders(root: str, skip: set[str] | None):
    """Yield (folder, entries, error) for root and the folders under it.

    entries is the folder's listing, or None with the OSError that refused
    it. Reparse points are not followed, the folders in skip (normalized) and
    everything below them are not visited, and the walk stops after a bounded
    number of folders.
    """
    skip = {_norm(path) for path in (skip or set())}
    pending = [root]
    scanned = 0
    while pending and scanned < _HELD_FOLDERS_MAX_SCANNED:
        folder = pending.pop()
        if _norm(folder) in skip or _is_reparse(folder):
            continue
        scanned += 1
        try:
            with os.scandir(folder) as listing:
                entries = list(listing)
        except OSError as error:
            yield folder, None, error
            continue
        yield folder, entries, None
        pending.extend(entry.path for entry in entries if entry.is_dir(follow_symlinks=False))


def held_folders(root: str, skip: set[str] | None = None, *, opener=None) -> list[str]:
    """The folders under root (root included) another program holds open.

    A folder that is some program's current folder, or that a program opened
    without delete sharing, cannot be removed or renamed until that program
    lets go (cowork-1-0-8 GAP-0058: hooks\\.outage-warnings stopped the deferred
    cleanup, and nothing said so at the console). The check opens each folder
    for delete with full sharing, as rmdir does, and closes it at once: it
    changes nothing. Off Windows nothing is held.
    """
    if opener is None:
        if sys.platform != "win32":
            return []
        opener = _folder_held
    return sorted(folder for folder, _entries, _error in _walk_folders(root, skip) if opener(folder))


def denied_entries(root: str, skip: set[str] | None = None, *, prober=None) -> list[str]:
    """The files and folders under root this account cannot remove (GAP-0063).

    An elevated run (Claude Desktop runs elevated as the built-in
    Administrator, and runs the hooks) left hooks\\.outage-warnings owned by
    Administrators with only SYSTEM and OWNER RIGHTS in its DACL. A token
    without elevation can neither list nor remove such a folder, so the
    deferred cleanup failed after the CLI had exited and the data folder
    stayed. Windows lets nobody but an administrator take such a file over,
    so the CLI says so before it exits. A folder this account cannot list is
    reported as a whole; every other file and folder is opened for delete
    with full sharing, as removal does, and closed at once: nothing changes.
    The folders in skip and what is below them are not checked; the walk is
    bounded. Off Windows nothing is denied.
    """
    if prober is None:
        if sys.platform != "win32":
            return []
        prober = _delete_denied
    skipped = {_norm(path) for path in (skip or set())}
    denied: list[str] = []
    probed = 0
    for folder, entries, error in _walk_folders(root, skip):
        if entries is None:
            if getattr(error, "winerror", None) == _ERROR_ACCESS_DENIED or isinstance(error, PermissionError):
                denied.append(folder)
            continue
        for entry in entries:
            if _norm(entry.path) in skipped:
                continue
            if probed >= _DENIED_ENTRIES_MAX_PROBED:
                return sorted(denied)
            probed += 1
            # A folder that can be listed is checked on its own visit.
            if not entry.is_dir(follow_symlinks=False) and prober(entry.path):
                denied.append(entry.path)
    return sorted(denied)


def _open_for_delete_error(path: str, access: int = _DELETE) -> int:
    """Open path for delete (or access) with full sharing and close it; 0 or the Windows error."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.argtypes = (
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    )
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel32.CloseHandle.restype = wintypes.BOOL
    handle = kernel32.CreateFileW(
        path,
        access,
        _FILE_SHARE_ALL,
        None,
        _OPEN_EXISTING,
        _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle is None or handle == _INVALID_HANDLE_VALUE:
        return ctypes.get_last_error()
    kernel32.CloseHandle(handle)
    return 0


def _folder_held(path: str) -> bool:
    """Whether another program holds the folder open without delete sharing."""
    return _open_for_delete_error(path) == _ERROR_SHARING_VIOLATION


def _delete_denied(path: str) -> bool:
    """Whether Windows refuses this account the right to delete path.

    A ReadOnly file goes only for an account that may write its attributes
    (GAP-1609): Windows refuses deleting it through its handle without that
    right too, so one whose attributes this account cannot write is denied.
    Before Windows 1809 / Server 2019 the attribute must be cleared first, so
    a file with another name (a hard link), whose shared attribute is never
    cleared, is denied as well.
    """
    if _open_for_delete_error(path) == _ERROR_ACCESS_DENIED:
        return True
    if not _file_attributes(path) & _FILE_ATTRIBUTE_READONLY:
        return False
    if _open_for_delete_error(path, _FILE_WRITE_ATTRIBUTES) == _ERROR_ACCESS_DENIED:
        return True
    return not _readonly_delete_by_handle_expected() and _link_count(path) > 1


def _cli_still_runs(plan: dict[str, object]) -> bool:
    """The launchers run .venv\\Scripts\\defenseclaw.exe: without it, running them again fails.

    The venv goes whole or not at all (_set_venv_aside), so one that is still
    there is the one the launchers ran.
    """
    return os.path.isfile(os.path.join(str(plan["managed_venv"]), "Scripts", "defenseclaw.exe"))


def _data_left_detail(
    plan: dict[str, object], data_dir: str, error: OSError, *, launchers_removed: bool = False
) -> str:
    """Say what is left of a data folder that could not go and what to do (GAP-2055).

    With launchers_removed the virtual environment was already gone, so the
    launchers went too and the step is a removal by hand (GAP-2574).
    """
    cause = error.__cause__
    held = getattr(cause, "filename", "") or ""
    install_root = str(plan["install_root"])
    shim = os.path.join(install_root, "defenseclaw.cmd")
    flags = " --binaries" if plan.get("remove_empty_install_root") else ""
    # A printed command holds a path only when the shell it is for reads that
    # path as typed: Command Prompt expands %NAME% even inside quotes, so rd
    # /s /q on a path with a literal %USERNAME% removes another folder
    # (GAP-2623). Otherwise the step names the folder and gives no command
    # with its path. A PowerShell line in single quotes would need winquote,
    # which this standard-library-only helper cannot import.
    if launchers_removed:
        if _CMD_METACHARACTERS & set(data_dir):
            rerun = f"remove the folder {data_dir} in File Explorer"
        else:
            rerun = f'remove the folder: in Command Prompt, run rd /s /q "{data_dir}"'
    elif os.path.isfile(shim):
        if (_CMD_METACHARACTERS | _POWERSHELL_DOUBLE_QUOTED_SPECIAL) & set(shim):
            rerun = (
                f"open a terminal in the folder {install_root} (in File Explorer: right-click it, Open in Terminal) "
                f"and run .\\defenseclaw.cmd uninstall --all{flags} --yes again"
            )
        else:
            # PowerShell (the Windows Terminal default) needs the & call
            # operator before a quoted command path; Command Prompt rejects it
            # (GAP-2082).
            rerun = (
                f'run & "{shim}" uninstall --all{flags} --yes again in PowerShell (in Command Prompt, leave out the &)'
            )
    else:
        rerun = "remove it by hand"
    if held:
        reason, remedy = _held_reason(cause)
        detail = f"could not remove {data_dir}: {held} {reason}. {remedy}, then {rerun}."
    else:
        detail = f"could not remove {data_dir}: {cause or error}. To finish, {rerun}."
    if launchers_removed:
        detail += " The rest of DefenseClaw is removed, its launchers included."
    try:
        left = sorted(os.listdir(data_dir))
    except OSError:
        left = []
    names = ", ".join(f"{name} (holds API keys)" if name == ".env" else name for name in left)
    return f"{detail} Still there: {names}." if names else detail


def _remove_earlier_results(status_path: str) -> None:
    """Remove the result files earlier uninstall runs left beside this one.

    Each run's result stays for the operator to read; only the newest is
    kept, so repeated uninstalls do not pile them up in TEMP.
    """
    folder, current = os.path.split(status_path)
    try:
        with os.scandir(folder) as entries:
            for entry in entries:
                name = entry.name
                if (
                    name == current
                    or not name.startswith("defenseclaw-uninstall-result-")
                    or not name.endswith(".json")
                    or not entry.is_file(follow_symlinks=False)
                    or _is_reparse(entry.path)
                ):
                    continue
                try:
                    os.unlink(entry.path)
                except OSError:
                    pass
    except OSError:
        pass


def _write_json(path: str, payload: dict[str, object]) -> None:
    temporary = f"{path}.tmp"
    with open(temporary, "w", encoding="utf-8") as stream:
        json.dump(payload, stream, sort_keys=True)
    os.replace(temporary, path)


def main() -> int:
    if sys.platform != "win32" or len(sys.argv) != 2:
        return 2
    manifest_path = os.path.abspath(sys.argv[1])
    status_path = ""
    ready_path = ""
    handle = 0
    launchers: list[tuple[int, float]] = []
    after_exit: list[str] = []
    after_exit_empty: list[str] = []
    gone: list[str] = []
    deferred = False
    started_at = time.time()
    try:
        with open(manifest_path, encoding="utf-8") as stream:
            plan = json.load(stream)
        status_path = os.path.abspath(str(plan["status_path"]))
        ready_path = os.path.abspath(str(plan["ready_path"]))
        _, data_dir, targets = _validate_plan(plan)
        interpreter_dirs = _interpreter_dirs(plan, data_dir)
        handle = _open_parent(plan)
        try:
            launchers = _open_launchers(plan)
        except OSError:
            launchers = []
        # The CLI prints this path once it sees ready, so it exists from then
        # on and is the only result file in TEMP (GAP-2054).
        _write_json(
            status_path,
            {
                "status": "scheduled",
                "detail": "cleanup starts when the uninstall command exits; "
                "this file says succeeded or failed when it finishes",
            },
        )
        _remove_earlier_results(status_path)
        _write_json(ready_path, {"status": "ready"})

        kernel32 = _kernel32()
        if kernel32.WaitForSingleObject(handle, 120_000) != 0:
            raise TimeoutError("uninstall parent did not exit within 120 seconds")
        # Bounded: a launcher or shell that outlives its wait does not block
        # cleanup.
        _wait_launchers(kernel32, launchers)

        # cmd.exe resumes the shim just after its launcher child exits. Leave a
        # bounded unwind window before removing launcher files; all paths are
        # revalidated again below before any deletion occurs.
        time.sleep(_LAUNCHER_UNWIND_GRACE_SECONDS)

        install_root, data_dir, targets = _validate_plan(plan)
        data_left: OSError | None = None
        if bool(plan.get("remove_data_dir")) and os.path.lexists(data_dir):
            first = os.lstat(data_dir)
            identity = (first.st_dev, first.st_ino)
            tries: list[None] = []

            def remove_data() -> None:
                # A new install that took the folder over between two tries
                # (its own folder, with its lock) is not a swap: the result
                # says superseded, as for a lock in the same folder (GAP-2149).
                _check_not_superseded(data_dir, started_at)
                # A try whose last rmdir lost to a late write (an open agent
                # session's hook logging into logs/) already took the ownership
                # markers. Later tries prove the folder by identity instead:
                # the same folder (volume serial and file id) the first check
                # approved, still reached through no link (GAP-2574).
                _check_same_folder(data_dir, identity, "the data folder")
                _validate_plan({**plan, "remove_data_dir": False} if tries else plan)
                tries.append(None)
                _remove_tree(
                    data_dir,
                    marker_names=_OWNERSHIP_MARKERS,
                    skip=set(interpreter_dirs),
                    identity=identity,
                    label="the data folder",
                )

            # Data before the launchers, the venv last and whole: while it is
            # there the launchers stay, so the uninstall can run again
            # (GAP-2055); once it went they go too (GAP-2574).
            try:
                _retry(remove_data, f"remove {data_dir}", _DATA_RETRY_DELAYS)
            except OSError as exc:
                if _cli_still_runs(plan):
                    raise OSError(_data_left_detail(plan, data_dir, exc)) from exc
                # The virtual environment goes last, so it is gone only when
                # everything else of ours went first. Launchers left behind
                # would run a removed CLI and "run it again" would fail: they
                # go as well, and the result says what is left (GAP-2574).
                data_left = exc
        # The data dir is gone (or only the helper's .uv is left in it), so
        # the ownership-marker check no longer applies.
        targets_plan = {**plan, "remove_data_dir": False}
        for target in targets:

            def remove_target(target=target):
                _validate_plan(targets_plan)
                _check_not_superseded(data_dir, started_at)
                remove_clearing_readonly(target, os.unlink)

            _retry(remove_target, f"remove {target}")
        if bool(plan.get("remove_empty_install_root")) and targets:
            # rmdir removes only an empty folder: one other tools use stays.
            try:
                os.rmdir(install_root)
            except OSError:
                pass
        after_exit = interpreter_dirs
        after_exit_empty = [data_dir] if bool(plan.get("remove_data_dir")) else []
        after_exit_empty.extend(
            os.path.dirname(path) for path in interpreter_dirs if os.path.basename(path) == "python"
        )
        gone = [data_dir] if bool(plan.get("remove_data_dir")) else []
        if data_left is not None:
            # Python writes this result: the after-exit cmd.exe step would
            # only say "remove it by hand".
            detail = _data_left_detail(plan, data_dir, data_left, launchers_removed=True)
            _write_json(status_path, {"status": "failed", "detail": detail})
        elif after_exit:
            # The folders that hold this Python go after it exits; cmd.exe
            # rewrites this file once that ran (GAP-1960).
            _write_json(
                status_path,
                {
                    "status": "removing",
                    "detail": "the last folders are removed after the helper exits; "
                    "this file says succeeded or failed when that finishes",
                },
            )
            deferred = True
        else:
            _write_json(status_path, {"status": "succeeded"})
        return 0
    except _SupersededError as exc:
        try:
            _write_json(status_path, {"status": "superseded", "detail": str(exc)})
        except OSError:
            pass
        return 0
    except Exception as exc:  # noqa: BLE001 - helper result boundary.
        payload = {"status": "failed", "detail": str(exc)}
        destination = status_path or f"{manifest_path}.failed.json"
        try:
            _write_json(destination, payload)
            if ready_path and not os.path.exists(ready_path):
                _write_json(ready_path, payload)
        except OSError:
            pass
        return 1
    finally:
        if handle:
            _kernel32().CloseHandle(handle)
        for launcher, _limit in launchers:
            _kernel32().CloseHandle(launcher)
        try:
            os.unlink(manifest_path)
        except OSError:
            pass
        if ready_path:
            try:
                os.unlink(ready_path)
            except OSError:
                pass
        try:
            os.unlink(__file__)
            os.rmdir(os.path.dirname(__file__))
        except OSError:
            pass
        result: dict[str, object] = {"status": "succeeded"}
        try:
            if _remove_after_exit(
                after_exit,
                after_exit_empty,
                status_path=status_path if deferred else "",
                gone=gone,
                data_dir=data_dir if gone else "",
            ):
                result = {}
        except OSError as exc:
            result = {"status": "failed", "detail": f"could not start the final removal: {exc}"}
        if deferred and result:
            try:
                _write_json(status_path, result)
            except OSError:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
