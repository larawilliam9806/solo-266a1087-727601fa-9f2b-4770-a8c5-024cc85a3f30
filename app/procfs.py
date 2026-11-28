"""Linux /proc scanner for deleted regular files that are still open or mapped."""

from __future__ import annotations

import errno
import os
import re
import stat
import time
from dataclasses import dataclass
from typing import Any

DELETED_SUFFIX = " (deleted)"

# Upper bound on retained holders for a single device:inode.  Normal log files
# have one or a handful of holders; anything this large means a fork-heavy
# process family and we must stop claiming a complete enumeration.
MAX_HOLDERS_PER_FILE = 4096


@dataclass(frozen=True)
class MapEntry:
    """One row of /proc/<pid>/maps."""

    start: int
    end: int
    perms: str
    dev_major: int
    dev_minor: int
    inode: int
    path: str

    @property
    def deleted_path(self) -> str | None:
        return parse_deleted_link(self.path) if self.path else None


@dataclass
class MapScan:
    entries: list[MapEntry] | None
    error_code: str | None = None
    error_message: str | None = None
    truncated: bool = False


def unescape_maps_path(path: str) -> str:
    """Undo the kernel's octal escaping of spaces/newlines in maps paths."""
    path = re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), path)
    return path.replace("\\\\", "\\")


def parse_maps(content: str) -> list[MapEntry]:
    """Parse /proc/<pid>/maps rows; unparsable rows are simply skipped."""
    entries: list[MapEntry] = []
    for line in content.splitlines():
        parts = line.split(maxsplit=5)
        if len(parts) < 5:
            continue
        address, perms, _offset, dev_text, inode_text = parts[:5]
        path = parts[5] if len(parts) > 5 else ""
        if "-" not in address or ":" not in dev_text:
            continue
        try:
            start_text, end_text = address.split("-", 1)
            major_text, minor_text = dev_text.split(":", 1)
            entries.append(
                MapEntry(
                    start=int(start_text, 16),
                    end=int(end_text, 16),
                    perms=perms,
                    dev_major=int(major_text, 16),
                    dev_minor=int(minor_text, 16),
                    inode=int(inode_text),
                    path=unescape_maps_path(path.strip()),
                )
            )
        except ValueError:
            continue
    return entries


def read_pid_maps(pid: int, proc_root: str = "/proc") -> MapScan:
    """Read a process's memory mappings.

    ``entries`` is shortened when the maps file was read up to the size cap.
    """
    maps_path = os.path.join(proc_root, str(pid), "maps")
    try:
        with open(maps_path, "r", encoding="utf-8", errors="replace") as handle:
            # Read one byte past the cap so truncation is detectable.
            content = handle.read(16 * 1024 * 1024 + 1)
    except FileNotFoundError:
        return MapScan(None, "pid_exited_during_scan", f"PID {pid} exited before its maps could be read")
    except PermissionError as exc:
        return MapScan(None, "permission_denied", f"permission denied reading {maps_path}: {exc}")
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return MapScan(None, "pid_exited_during_scan", f"PID {pid} exited before its maps could be read")
        return MapScan(None, "maps_unreadable", f"cannot read {maps_path}: {exc}")

    truncated = len(content) > 16 * 1024 * 1024
    if truncated:
        content = content[: 16 * 1024 * 1024]
    return MapScan(parse_maps(content), truncated=truncated)


def stat_mapping(
    pid: int,
    mapping: MapEntry,
    proc_root: str = "/proc",
) -> tuple[os.stat_result | None, str | None, str | None]:
    """Stat a mapped range through /proc/<pid>/map_files when permitted.

    ``maps`` itself carries no file size or block allocation.  Root with
    CAP_SYS_PTRACE can resolve the magic link; without it the kernel returns
    EACCES/EPERM.  This is best-effort: callers only treat the failure as
    material when no other reference revealed the allocation.
    """
    path = os.path.join(
        proc_root, str(pid), "map_files", f"{mapping.start:x}-{mapping.end:x}"
    )
    try:
        result = os.stat(path)
    except FileNotFoundError:
        return None, "mapping_stat_unavailable", f"mapping {path} disappeared during scan"
    except PermissionError as exc:
        return None, "permission_denied", f"permission denied statting mapping {path}: {exc}"
    except OSError as exc:
        return None, "mapping_stat_unavailable", f"cannot stat mapping {path}: {exc}"
    if not stat.S_ISREG(result.st_mode):
        return None, "mapping_not_regular", f"mapping {path} is not a regular file"
    return result, None, None


def pid_has_user_address_space(pid: int, proc_root: str = "/proc") -> bool | None:
    """True for tasks with an mm (user threads), False for kernel threads.

    Kernel threads have no address space and no /proc/<pid>/maps content; an
    unreadable maps file for them is not an enumeration gap.  ``None`` means
    the status file could not be read, so the caller must stay conservative.
    """
    status_path = os.path.join(proc_root, str(pid), "status")
    try:
        with open(status_path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.startswith("VmSize:"):
                    return True
    except FileNotFoundError:
        return None
    except OSError:
        return None
    return False


def holder_identity_signature(
    boot_id: str | None,
    pid: int,
    start_time_ticks: int | None,
) -> str | None:
    """Stable identity of a holder process.

    Intentionally independent of ``comm``: a thread renaming itself changes the
    short command name without replacing the process.
    """
    if start_time_ticks is None:
        return None
    return f"{boot_id or 'unknown-boot'}:{pid}:{start_time_ticks}"


class ProcfsUnavailable(RuntimeError):
    """Raised when /proc itself cannot be enumerated."""


@dataclass(frozen=True)
class PidIdentity:
    pid: int
    exists: bool
    start_time_ticks: int | None = None
    comm: str | None = None
    state: str | None = None
    boot_id: str | None = None
    error_code: str | None = None
    error_message: str | None = None

    @property
    def identity_signature(self) -> str | None:
        if not self.exists or self.start_time_ticks is None:
            return None
        return f"{self.boot_id or 'unknown-boot'}:{self.pid}:{self.start_time_ticks}"

    @property
    def is_terminated(self) -> bool:
        # Z is zombie/defunct and X/x are dead.  Such a task has already
        # released its FDs even though /proc/<pid> can remain until reaped.
        return (not self.exists) or self.state in {"Z", "X", "x"}

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "exists": self.exists,
            "alive": not self.is_terminated,
            "terminated": self.is_terminated,
            "state": self.state,
            "start_time_ticks": self.start_time_ticks,
            "comm": self.comm,
            "boot_id": self.boot_id,
            "identity_signature": self.identity_signature,
            "error_code": self.error_code,
            "error_message": self.error_message,
        }


def iso_now() -> str:
    """Return a UTC timestamp in ISO-8601 form with a trailing Z."""
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def read_boot_id(proc_root: str = "/proc") -> str | None:
    try:
        with open(os.path.join(proc_root, "sys", "kernel", "random", "boot_id"), "r", encoding="ascii") as handle:
            return handle.read().strip() or None
    except OSError:
        return None


def list_pids(proc_root: str = "/proc") -> list[int]:
    try:
        names = os.listdir(proc_root)
    except OSError as exc:
        raise ProcfsUnavailable(f"cannot list {proc_root}: {exc}") from exc

    pids: list[int] = []
    for name in names:
        if name.isdigit():
            pids.append(int(name))
    return sorted(set(pids))


def read_pid_identity(pid: int, proc_root: str = "/proc", boot_id: str | None = None) -> PidIdentity:
    """Read a PID and its start time, which distinguishes a reused PID."""
    pid_dir = os.path.join(proc_root, str(pid))
    stat_path = os.path.join(pid_dir, "stat")

    try:
        with open(stat_path, "r", encoding="utf-8", errors="replace") as handle:
            raw = handle.read()
    except FileNotFoundError:
        return PidIdentity(pid=pid, exists=False, boot_id=boot_id)
    except PermissionError as exc:
        return PidIdentity(
            pid=pid,
            exists=True,
            boot_id=boot_id,
            error_code="permission_denied",
            error_message=f"permission denied reading {stat_path}: {exc}",
        )
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return PidIdentity(pid=pid, exists=False, boot_id=boot_id)
        return PidIdentity(
            pid=pid,
            exists=os.path.isdir(pid_dir),
            boot_id=boot_id,
            error_code="proc_read_error",
            error_message=f"cannot read {stat_path}: {exc}",
        )

    # comm is parenthesized and may itself contain spaces/parentheses.
    last_rparen = raw.rfind(")")
    comm: str | None = None
    state: str | None = None
    start_time: int | None = None
    if last_rparen >= 0:
        first_lparen = raw.find("(")
        if 0 <= first_lparen < last_rparen:
            comm = raw[first_lparen + 1 : last_rparen]
        after_comm = raw[last_rparen + 2 :].split()
        if after_comm:
            state = after_comm[0]
        # Field 22 in /proc/pid/stat is starttime; index 19 after field 2.
        if len(after_comm) >= 20:
            try:
                start_time = int(after_comm[19])
            except ValueError:
                start_time = None

    if start_time is None:
        return PidIdentity(
            pid=pid,
            exists=True,
            comm=comm,
            state=state,
            boot_id=boot_id,
            error_code="identity_unreadable",
            error_message=f"could not parse process start time from {stat_path}",
        )

    return PidIdentity(
        pid=pid,
        exists=True,
        start_time_ticks=start_time,
        comm=comm,
        state=state,
        boot_id=boot_id,
    )


def parse_deleted_link(link_target: str) -> str | None:
    """Return the original path for a kernel '(deleted)' fd link."""
    if not link_target.endswith(DELETED_SUFFIX):
        return None
    original = link_target[: -len(DELETED_SUFFIX)]
    return original or None


def looks_like_log(path: str, mountpoint: str | None = None) -> bool:
    """Heuristic for log file names and log directories."""
    lowered = path.lower()
    name = os.path.basename(lowered)

    if name.endswith(".log") or ".log." in name or "log" in name:
        return True
    if re.search(r"(?:^|[._-])log(?:[._-]|$)", name):
        return True
    if name in {"syslog", "messages", "kern", "auth", "daemon", "user", "mail"}:
        return True
    if "/var/log/" in lowered or lowered.startswith("/var/log/"):
        return True
    if "/log/" in lowered or "/logs/" in lowered:
        return True

    if mountpoint:
        mp = mountpoint.lower().rstrip(os.sep)
        if mp.endswith("/log") or mp.endswith("/logs") or "/log/" in mp or "/logs/" in mp:
            return True
        if re.search(r"(?:^|[._/-])logs?(?:[._/-]|$)", mp + "/"):
            return True

    return False


def is_within(path: str, root: str) -> bool:
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:
        return False


def _error(
    scope: str,
    code: str,
    message: str,
    *,
    pid: int | None = None,
    fd: int | None = None,
) -> dict[str, Any]:
    item: dict[str, Any] = {"scope": scope, "code": code, "message": message}
    if pid is not None:
        item["pid"] = pid
    if fd is not None:
        item["fd"] = fd
    return item


def _finalize_file(raw: dict[str, Any]) -> dict[str, Any]:
    holder_map: dict[int, dict[str, Any]] = raw.pop("_holder_map")
    holders: list[dict[str, Any]] = []
    for pid in sorted(holder_map):
        holder = holder_map[pid]
        holder["fds"].sort(key=lambda item: item["fd"])
        holder["mappings"].sort(key=lambda item: (item["start"], item["end"]))
        holder["has_open_fd"] = bool(holder["fds"])
        holder["has_mapping"] = bool(holder["mappings"])
        holder["mapping_only"] = holder["has_mapping"] and not holder["has_open_fd"]
        holder["reference_count"] = len(holder["fds"]) + len(holder["mappings"])
        holders.append(holder)

    raw["holders"] = holders
    raw["holder_pids"] = [holder["pid"] for holder in holders]
    raw["holder_identities"] = {
        str(holder["pid"]): {
            "start_time_ticks": holder.get("start_time_ticks"),
            "boot_id": holder.get("boot_id"),
            "identity_signature": holder.get("identity_signature"),
            "comm": holder.get("comm"),
        }
        for holder in holders
    }
    raw["holder_count"] = len(holders)
    raw["open_fd_holder_count"] = sum(1 for holder in holders if holder["has_open_fd"])
    raw["mapping_only_holder_count"] = sum(1 for holder in holders if holder["has_mapping"] and not holder["has_open_fd"])
    raw["open_fd_observed"] = raw["open_fd_holder_count"] > 0
    raw["mapped_observed"] = any(holder["has_mapping"] for holder in holders)
    return raw


def _record_holder_reference(
    files_by_key: dict[str, dict[str, Any]],
    device: int,
    inode: int,
    *,
    holder: PidIdentity,
    display_path: str,
    deleted_link_target: str,
    match_basis: str,
    is_log: bool,
    allocated_blocks: int | None,
    logical_size_bytes: int | None,
    nlink: int | None,
    block_size: int | None,
    fd_number: int | None = None,
    fd_path: str | None = None,
    mapping: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Merge one FD or mapping reference into the device:inode record.

    A process is recorded once per file even when it holds several FDs and
    several mappings.  Returns ``None`` when the holder map is already over its
    guard limit (the caller treats that as an incomplete scan).

    ``discovered_via`` records what first revealed the file in this scan:
    ``open_fd`` or ``memory_mapping``.
    """
    key = f"{device}:{inode}"
    block_values = [] if allocated_blocks is None else [allocated_blocks]

    if key not in files_by_key:
        via = "open_fd" if fd_number is not None else "memory_mapping"
        files_by_key[key] = {
            "file_key": key,
            "device": device,
            "inode": inode,
            "display_path": display_path,
            "deleted_link_target": deleted_link_target,
            "match_basis": match_basis,
            "deleted": True,
            "regular_file": True,
            "log_like": is_log,
            "nlink": nlink,
            "logical_size_bytes": logical_size_bytes,
            "allocated_blocks_512": allocated_blocks,
            "allocated_disk_blocks": allocated_blocks,
            "block_unit_bytes": 512,
            "allocated_bytes": None if allocated_blocks is None else allocated_blocks * 512,
            "filesystem_preferred_block_size": block_size,
            "allocation_consistent": True,
            "allocation_known": allocated_blocks is not None,
            "observed_allocated_blocks": block_values,
            "open_fd_observed": fd_number is not None,
            "mapped_observed": mapping is not None,
            "discovered_via": via,
            "_holder_map": {},
        }

    file_record = files_by_key[key]
    if fd_number is not None:
        file_record["open_fd_observed"] = True
    if mapping is not None:
        file_record["mapped_observed"] = True

    if allocated_blocks is not None:
        if file_record["allocated_blocks_512"] is None:
            file_record["allocated_blocks_512"] = allocated_blocks
            file_record["allocated_disk_blocks"] = allocated_blocks
            file_record["allocated_bytes"] = allocated_blocks * 512
            file_record["allocation_known"] = True
            file_record["observed_allocated_blocks"] = [allocated_blocks]
        elif allocated_blocks not in file_record["observed_allocated_blocks"]:
            file_record["observed_allocated_blocks"].append(allocated_blocks)
            file_record["allocation_consistent"] = False
    if file_record["logical_size_bytes"] is None and logical_size_bytes is not None:
        file_record["logical_size_bytes"] = logical_size_bytes
    if file_record["nlink"] is None and nlink is not None:
        file_record["nlink"] = nlink

    holder_map: dict[int, dict[str, Any]] = file_record["_holder_map"]
    if holder.pid not in holder_map:
        if len(holder_map) >= MAX_HOLDERS_PER_FILE:
            return None
        holder_map[holder.pid] = {
            "pid": holder.pid,
            "comm": holder.comm,
            "start_time_ticks": holder.start_time_ticks,
            "boot_id": holder.boot_id,
            "identity_signature": holder_identity_signature(
                holder.boot_id, holder.pid, holder.start_time_ticks
            ),
            "fds": [],
            "mappings": [],
        }
    holder_record = holder_map[holder.pid]
    if fd_number is not None:
        holder_record["fds"].append({"fd": fd_number, "fd_path": fd_path})
    if mapping is not None:
        holder_record["mappings"].append(dict(mapping))
    return file_record


def _scan_once(
    mountpoint: str,
    proc_root: str = "/proc",
    *,
    only_logs: bool = False,
    tracked_keys: set[str] | None = None,
) -> dict[str, Any]:
    """
    Enumerate deleted regular files still referenced by /proc/<pid>/fd, and
    every process that still references those same device:inode pairs through a
    memory mapping in /proc/<pid>/maps.

    ``tracked_keys`` carries device:inode keys from an earlier assessment; a
    recheck uses it so a file that has lost its last open FD but is still
    mapped remains visible.  New assessments leave it empty and discover
    candidate logs from open FDs only.

    ``complete`` is false if any process, FD, or mapping cannot be inspected
    enough to prove that all holders were found.  Callers must treat that as
    "unable to confirm" rather than as a zero-holder result.
    """
    target_path = os.path.realpath(os.path.abspath(os.path.expanduser(mountpoint)))
    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    files_by_key: dict[str, dict[str, Any]] = {}
    tracked_key_set = set(tracked_keys or ())
    complete = True

    try:
        mount_stat = os.stat(target_path)
    except OSError as exc:
        return {
            "complete": False,
            "proc_root": proc_root,
            "mountpoint": target_path,
            "is_mountpoint": os.path.ismount(target_path),
            "boot_id": read_boot_id(proc_root),
            "scanned_at": iso_now(),
            "pid_count": 0,
            "files": [],
            "errors": [_error("mountpoint", "mountpoint_unreadable", str(exc))],
            "warnings": [],
        }

    is_mountpoint = os.path.ismount(target_path)
    boot_id = read_boot_id(proc_root)

    try:
        pids = list_pids(proc_root)
    except ProcfsUnavailable as exc:
        return {
            "complete": False,
            "proc_root": proc_root,
            "mountpoint": target_path,
            "mount_device": mount_stat.st_dev,
            "is_mountpoint": is_mountpoint,
            "boot_id": boot_id,
            "scanned_at": iso_now(),
            "pid_count": 0,
            "files": [],
            "errors": [_error("proc", "proc_unavailable", str(exc))],
            "warnings": [],
        }

    # Pass 1: open descriptors.  For a fresh assessment this is the discovery
    # source: candidate logs are deleted regular files that some process still
    # holds open.  Tracked keys additionally keep a recheck's original files in
    # scope even if every FD has since been closed.
    pid_states: list[dict[str, Any]] = []

    for pid in pids:
        identity = read_pid_identity(pid, proc_root, boot_id)
        if not identity.exists:
            complete = False
            errors.append(
                _error(
                    "pid",
                    "pid_exited_during_scan",
                    f"PID {pid} disappeared while scanning; its files cannot be ruled out",
                    pid=pid,
                )
            )
            continue

        if identity.state in {"Z", "X", "x"}:
            # The task is dead/zombie and kernel has already closed its FDs and
            # torn down its address space.  /proc/<pid> may remain only because
            # its parent has not waited.
            continue

        if identity.error_code:
            complete = False
            errors.append(
                _error(
                    "pid",
                    identity.error_code,
                    identity.error_message or "process identity could not be read",
                    pid=pid,
                )
            )

        # Kernel threads have no user address space and expose no fd/maps
        # content.  Their absence is structural, not an enumeration gap.
        has_address_space = pid_has_user_address_space(pid, proc_root)
        if has_address_space is False:
            continue

        # Record the PID before either pass so a partial FD-scan failure does
        # not also hide its memory mappings from pass 2.
        pid_states.append({"pid": pid, "identity": identity, "has_address_space": has_address_space})

        fd_dir = os.path.join(proc_root, str(pid), "fd")
        try:
            with os.scandir(fd_dir) as scanner:
                fd_entries = list(scanner)
        except FileNotFoundError:
            if read_pid_identity(pid, proc_root, boot_id).is_terminated:
                complete = False
                errors.append(
                    _error(
                        "pid",
                        "pid_exited_during_scan",
                        f"PID {pid} exited before its FD directory was scanned",
                        pid=pid,
                    )
                )
                continue
            # The task is alive but its fd directory is momentarily absent.
            # Mappings may still be readable, so keep going conservatively.
            complete = False
            errors.append(
                _error(
                    "fd_dir",
                    "fd_directory_unreadable",
                    f"FD directory {fd_dir} is missing for a live PID; FDs cannot be ruled out",
                    pid=pid,
                )
            )
            fd_entries = []
        except PermissionError as exc:
            complete = False
            errors.append(
                _error(
                    "fd_dir",
                    "permission_denied",
                    f"permission denied scanning {fd_dir}: {exc}",
                    pid=pid,
                )
            )
            fd_entries = []
        except OSError as exc:
            complete = False
            errors.append(
                _error("fd_dir", "fd_directory_unreadable", f"cannot scan {fd_dir}: {exc}", pid=pid)
            )
            fd_entries = []

        for entry in fd_entries:
            try:
                fd = int(entry.name)
            except (TypeError, ValueError):
                continue

            try:
                link_target = os.readlink(entry.path)
            except FileNotFoundError:
                continue
            except PermissionError as exc:
                complete = False
                errors.append(
                    _error(
                        "fd",
                        "permission_denied",
                        f"permission denied reading FD symlink: {exc}",
                        pid=pid,
                        fd=fd,
                    )
                )
                continue
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    continue
                complete = False
                errors.append(
                    _error("fd", "fd_link_unreadable", f"cannot read FD symlink: {exc}", pid=pid, fd=fd)
                )
                continue

            original_path = parse_deleted_link(link_target)
            if original_path is None:
                continue

            try:
                fd_stat = os.stat(entry.path)
            except FileNotFoundError:
                continue
            except PermissionError as exc:
                complete = False
                errors.append(
                    _error(
                        "fd_stat",
                        "permission_denied",
                        f"permission denied statting open FD: {exc}",
                        pid=pid,
                        fd=fd,
                    )
                )
                continue
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    continue
                complete = False
                errors.append(
                    _error("fd_stat", "fd_stat_unreadable", f"cannot stat open FD: {exc}", pid=pid, fd=fd)
                )
                continue

            if not stat.S_ISREG(fd_stat.st_mode):
                continue

            original_abs = os.path.normpath(os.path.abspath(original_path))
            inside_path = is_within(original_abs, target_path)
            same_device = fd_stat.st_dev == mount_stat.st_dev

            if is_mountpoint:
                # A mount point identifies a filesystem.  Prefer path prefix,
                # but accept device identity if procfs path encoding is odd.
                matches = inside_path or same_device
                match_basis = "path_prefix" if inside_path else "mount_device"
            else:
                # A plain directory request is treated as a path scope.
                matches = inside_path
                match_basis = "path_prefix"

            if not matches:
                continue

            is_log = looks_like_log(original_abs, target_path)
            if only_logs and not is_log:
                continue

            key = f"{fd_stat.st_dev}:{fd_stat.st_ino}"

            file_record = _record_holder_reference(
                files_by_key,
                fd_stat.st_dev,
                fd_stat.st_ino,
                holder=identity,
                display_path=original_abs,
                deleted_link_target=link_target,
                match_basis=match_basis,
                is_log=is_log,
                allocated_blocks=int(fd_stat.st_blocks),
                logical_size_bytes=int(fd_stat.st_size),
                nlink=int(fd_stat.st_nlink),
                block_size=fd_stat.st_blksize,
                fd_number=fd,
                fd_path=entry.path,
            )
            if file_record is None:
                complete = False
                errors.append(
                    _error(
                        "file",
                        "holder_limit_exceeded",
                        (
                            f"more than {MAX_HOLDERS_PER_FILE} holder processes reference "
                            f"device:inode {fd_stat.st_dev}:{fd_stat.st_ino}; enumeration is incomplete"
                        ),
                        pid=pid,
                        fd=fd,
                    )
                )
            elif not file_record["allocation_consistent"]:
                complete = False
                warnings.append(
                    _error(
                        "file",
                        "allocation_changed_during_scan",
                        (
                            f"allocation for {file_record['file_key']} differed between references: "
                            f"{file_record['observed_allocated_blocks']}"
                        ),
                    )
                )

    # Pass 2: memory mappings.  A deleted log whose last FD was closed can
    # still hold its blocks through mmap(), so every PID is inspected and any
    # mapping of an already discovered or tracked inode is attached to that
    # file.  A process is one holder even when it has both FDs and mappings.
    for state in pid_states:
        pid = state["pid"]
        identity: PidIdentity = state["identity"]
        map_scan = read_pid_maps(pid, proc_root)
        if map_scan.entries is None and state.get("has_address_space") is False:
            # Kernel thread: no user mappings to enumerate by definition.
            map_scan.entries = []
        if map_scan.entries is None:
            complete = False
            errors.append(
                _error(
                    "maps",
                    map_scan.error_code or "maps_unreadable",
                    map_scan.error_message or f"cannot read mappings for PID {pid}",
                    pid=pid,
                )
            )
            continue
        if map_scan.truncated:
            complete = False
            errors.append(
                _error(
                    "maps",
                    "maps_truncated",
                    f"mappings for PID {pid} exceeded the read limit; mapped files cannot be fully enumerated",
                    pid=pid,
                )
            )

        for mapping in map_scan.entries:
            original_path = mapping.deleted_path
            if original_path is None:
                continue
            original_abs = os.path.normpath(os.path.abspath(original_path))
            inside_path = is_within(original_abs, target_path)
            mapping_device = os.makedev(mapping.dev_major, mapping.dev_minor)
            same_device = mapping_device == mount_stat.st_dev

            if is_mountpoint:
                matches = inside_path or same_device
                match_basis = "path_prefix" if inside_path else "mount_device"
            else:
                matches = inside_path
                match_basis = "path_prefix"

            if not matches:
                continue

            is_log = looks_like_log(original_abs, target_path)
            if only_logs and not is_log:
                continue

            key = f"{mapping_device}:{mapping.inode}"
            if key not in files_by_key and key not in tracked_key_set:
                # Do not widen a new assessment to every deleted mapped file
                # (shared libraries, database segments, ...).  Only files found
                # through an open FD, or previously assessed, are tracked.
                continue

            existing = files_by_key.get(key)
            mapping_stat = None
            mapping_stat_error: tuple[str, str] | None = None
            if existing is None or existing.get("allocated_blocks_512") is None:
                # maps gives no allocation; map_files is the only way to learn
                # st_blocks for a mapping-only reference.
                mapping_stat, err_code, err_message = stat_mapping(pid, mapping, proc_root)
                if mapping_stat is None and err_code is not None and err_message is not None:
                    mapping_stat_error = (err_code, err_message)

            if mapping_stat is not None:
                allocated_blocks: int | None = int(mapping_stat.st_blocks)
                logical_size_bytes: int | None = int(mapping_stat.st_size)
                nlink: int | None = int(mapping_stat.st_nlink)
                block_size: int | None = mapping_stat.st_blksize
            else:
                allocated_blocks = None
                logical_size_bytes = None
                nlink = None
                block_size = None

            file_record = _record_holder_reference(
                files_by_key,
                mapping_device,
                mapping.inode,
                holder=identity,
                display_path=original_abs,
                deleted_link_target=original_abs + DELETED_SUFFIX,
                match_basis=match_basis,
                is_log=is_log,
                allocated_blocks=allocated_blocks,
                logical_size_bytes=logical_size_bytes,
                nlink=nlink,
                block_size=block_size,
                mapping={
                    "start": mapping.start,
                    "end": mapping.end,
                    "perms": mapping.perms,
                    "length_bytes": mapping.end - mapping.start,
                },
            )
            if file_record is not None and mapping_stat_error is not None:
                if not file_record["allocation_known"]:
                    file_record.setdefault("allocation_unverifiable_reasons", []).append(
                        {
                            "code": mapping_stat_error[0],
                            "pid": pid,
                            "message": mapping_stat_error[1],
                        }
                    )

    files = [_finalize_file(record) for _, record in sorted(files_by_key.items())]

    try:
        vfs = os.statvfs(target_path)
        filesystem = {
            "fragment_size_bytes": vfs.f_frsize,
            "block_size_bytes": vfs.f_bsize,
            "total_bytes": vfs.f_blocks * vfs.f_frsize,
            "free_bytes": vfs.f_bfree * vfs.f_frsize,
            "available_to_unprivileged_bytes": vfs.f_bavail * vfs.f_frsize,
        }
    except OSError:
        filesystem = None

    return {
        "complete": complete,
        "proc_root": proc_root,
        "mountpoint": target_path,
        "is_mountpoint": is_mountpoint,
        "mount_device": mount_stat.st_dev,
        "boot_id": boot_id,
        "scanned_at": iso_now(),
        "pid_count": len(pids),
        "files": files,
        "errors": errors,
        "warnings": warnings,
        "filesystem": filesystem,
    }


def scan_deleted_regular_files(
    mountpoint: str,
    proc_root: str = "/proc",
    *,
    only_logs: bool = False,
    tracked_keys: set[str] | None = None,
    max_attempts: int = 3,
) -> dict[str, Any]:
    """Scan with short retries when unrelated processes exit during traversal.

    Permission and identity errors are not retried away.  A PID disappearing
    between listdir and scanning is a traversal race; repeating the pass gives
    a stable point-in-time result unless process churn continues.
    """
    attempts = max(1, max_attempts)
    last_result: dict[str, Any] | None = None

    for attempt in range(1, attempts + 1):
        result = _scan_once(
            mountpoint, proc_root, only_logs=only_logs, tracked_keys=tracked_keys
        )
        transient = any(error.get("code") == "pid_exited_during_scan" for error in result.get("errors", []))
        if not transient or attempt == attempts:
            if transient and attempt == attempts:
                result.setdefault("warnings", []).append(
                    _error(
                        "scan",
                        "stable_enumeration_unavailable",
                        f"process table changed during all {attempts} scan attempts",
                    )
                )
            result["scan_attempts"] = attempt
            return result

        last_result = result
        time.sleep(0.05 * attempt)

    # Defensive fallback; the loop always returns on the final attempt.
    assert last_result is not None
    return last_result
