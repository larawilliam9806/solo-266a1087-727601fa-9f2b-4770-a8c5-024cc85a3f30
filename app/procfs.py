"""Linux /proc scanner for deleted regular files that are still open."""

from __future__ import annotations

import errno
import os
import re
import stat
import time
from dataclasses import dataclass
from typing import Any

DELETED_SUFFIX = " (deleted)"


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
    return raw


def _scan_once(
    mountpoint: str,
    proc_root: str = "/proc",
    *,
    only_logs: bool = False,
) -> dict[str, Any]:
    """
    Enumerate deleted regular files still referenced by /proc/<pid>/fd.

    ``complete`` is false if any process or FD cannot be inspected enough to
    prove that all holders were found.  Callers must treat that as "unable to
    confirm" rather than as a zero-holder result.
    """
    target_path = os.path.realpath(os.path.abspath(os.path.expanduser(mountpoint)))
    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    files_by_key: dict[str, dict[str, Any]] = {}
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

    for pid in pids:
        identity = read_pid_identity(pid, proc_root, boot_id)
        if not identity.exists:
            complete = False
            errors.append(
                _error(
                    "pid",
                    "pid_exited_during_scan",
                    f"PID {pid} disappeared while scanning; its FDs cannot be ruled out",
                    pid=pid,
                )
            )
            continue

        if identity.state in {"Z", "X", "x"}:
            # The task is dead/zombie and kernel has already closed its FDs.
            # /proc/<pid> may remain only because its parent has not waited.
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

        fd_dir = os.path.join(proc_root, str(pid), "fd")
        try:
            with os.scandir(fd_dir) as scanner:
                fd_entries = list(scanner)
        except FileNotFoundError:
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
            continue
        except OSError as exc:
            complete = False
            errors.append(
                _error("fd_dir", "fd_directory_unreadable", f"cannot scan {fd_dir}: {exc}", pid=pid)
            )
            continue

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
            allocated_blocks = int(fd_stat.st_blocks)
            allocated_bytes = allocated_blocks * 512

            if key not in files_by_key:
                files_by_key[key] = {
                    "file_key": key,
                    "device": fd_stat.st_dev,
                    "inode": fd_stat.st_ino,
                    "display_path": original_abs,
                    "deleted_link_target": link_target,
                    "match_basis": match_basis,
                    "deleted": True,
                    "regular_file": True,
                    "log_like": is_log,
                    "nlink": fd_stat.st_nlink,
                    "logical_size_bytes": int(fd_stat.st_size),
                    "allocated_blocks_512": allocated_blocks,
                    "allocated_disk_blocks": allocated_blocks,
                    "block_unit_bytes": 512,
                    "allocated_bytes": allocated_bytes,
                    "filesystem_preferred_block_size": fd_stat.st_blksize,
                    "allocation_consistent": True,
                    "observed_allocated_blocks": [allocated_blocks],
                    "_holder_map": {},
                }

            file_record = files_by_key[key]
            if allocated_blocks not in file_record["observed_allocated_blocks"]:
                file_record["observed_allocated_blocks"].append(allocated_blocks)
                file_record["allocation_consistent"] = False
                complete = False
                warnings.append(
                    _error(
                        "file",
                        "allocation_changed_during_scan",
                        (
                            f"allocation for {key} differed between FDs: "
                            f"{file_record['observed_allocated_blocks']}"
                        ),
                    )
                )

            holder_map: dict[int, dict[str, Any]] = file_record["_holder_map"]
            if pid not in holder_map:
                holder_map[pid] = {
                    "pid": pid,
                    "comm": identity.comm,
                    "start_time_ticks": identity.start_time_ticks,
                    "boot_id": identity.boot_id,
                    "identity_signature": identity.identity_signature,
                    "fds": [],
                }
            holder_map[pid]["fds"].append(
                {
                    "fd": fd,
                    "fd_path": entry.path,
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
        result = _scan_once(mountpoint, proc_root, only_logs=only_logs)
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
