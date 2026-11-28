from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.service import DiskReclamationService  # noqa: E402


def _start_holder(log_path: Path, tmp_path: Path) -> subprocess.Popen:
    script = tmp_path / f"holder-{os.getpid()}-{time.time_ns()}.py"
    script.write_text(
        "import os, time\n"
        f"fd = os.open({str(log_path)!r}, os.O_RDWR | os.O_APPEND)\n"
        "print(os.getpid(), fd, flush=True)\n"
        "while True:\n"
        "    time.sleep(3600)\n",
        encoding="utf-8",
    )
    proc = subprocess.Popen(
        [sys.executable, str(script)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    line = proc.stdout.readline().strip()
    pid_text, fd_text = line.split()
    proc.holder_pid = int(pid_text)  # type: ignore[attr-defined]
    proc.holder_fd = int(fd_text)  # type: ignore[attr-defined]
    return proc


def _start_mapping_holder(log_path: Path, tmp_path: Path) -> subprocess.Popen:
    """Start a process that mmaps a file, then closes the FD.

    After the close only the mapping keeps the (deleted) inode allocated, which
    is the case a pure /proc/<pid>/fd scan misses.  ctypes is used because
    Python's ``mmap.mmap(fd, ...)`` duplicates the descriptor internally, so a
    Python-level close would still leave an open fd behind.
    """
    script = tmp_path / f"map-holder-{os.getpid()}-{time.time_ns()}.py"
    script.write_text(
        "import ctypes, os, time\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "libc.mmap.restype = ctypes.c_void_p\n"
        "libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,"
        " ctypes.c_int, ctypes.c_int, ctypes.c_long]\n"
        f"fd = os.open({str(log_path)!r}, os.O_RDWR)\n"
        "address = libc.mmap(None, 4096, 1, 1, fd, 0)\n"
        "assert address != ctypes.c_void_p(-1).value, ctypes.get_errno()\n"
        "os.close(fd)\n"
        "print(os.getpid(), flush=True)\n"
        "while True:\n"
        "    time.sleep(3600)\n",
        encoding="utf-8",
    )
    proc = subprocess.Popen(
        [sys.executable, str(script)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    proc.holder_pid = int(proc.stdout.readline().strip())  # type: ignore[attr-defined]
    proc.has_fd = False  # type: ignore[attr-defined]
    return proc


@pytest.fixture
def deleted_shared_log(tmp_path: Path):
    mountpoint = tmp_path / "logmount"
    mountpoint.mkdir()
    log_path = mountpoint / "shared.log"
    size = 8 * 1024 * 1024

    with open(log_path, "wb") as handle:
        handle.write(b"log-line\n" * 1024)
        handle.flush()
        os.fsync(handle.fileno())
        os.posix_fallocate(handle.fileno(), 0, size)
        blocks = os.fstat(handle.fileno()).st_blocks

    first = _start_holder(log_path, tmp_path)
    second = _start_holder(log_path, tmp_path)
    pids = [first.holder_pid, second.holder_pid]

    # Wait until both PIDs visibly hold the expected inode, then unlink.
    expected_inode = os.stat(log_path).st_ino
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            if all(os.stat(f"/proc/{pid}/fd/{first.holder_fd}").st_ino == expected_inode for pid in pids):
                break
        except FileNotFoundError:
            pass
        time.sleep(0.05)

    os.unlink(log_path)
    time.sleep(0.1)

    yield {
        "mountpoint": mountpoint,
        "log_path": log_path,
        "pids": pids,
        "processes": [first, second],
        "allocated_bytes": blocks * 512,
        "allocated_blocks": blocks,
        "inode": expected_inode,
    }

    for proc in [first, second]:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


@pytest.fixture
def deleted_log_with_mapping_only_holder(tmp_path: Path):
    """One FD holder plus one process that only memory-maps the deleted log."""
    mountpoint = tmp_path / "logmount-map"
    mountpoint.mkdir()
    log_path = mountpoint / "shared.log"
    size = 2 * 1024 * 1024

    with open(log_path, "wb") as handle:
        handle.write(b"log-line\n" * 1024)
        handle.flush()
        os.fsync(handle.fileno())
        os.posix_fallocate(handle.fileno(), 0, size)
        blocks = os.fstat(handle.fileno()).st_blocks

    fd_holder = _start_holder(log_path, tmp_path)
    map_holder = _start_mapping_holder(log_path, tmp_path)
    inode = os.stat(log_path).st_ino

    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            mapping_text = Path(f"/proc/{map_holder.holder_pid}/maps").read_text(errors="replace")
            if str(inode) in mapping_text and os.stat(f"/proc/{fd_holder.holder_pid}/fd/{fd_holder.holder_fd}").st_ino == inode:
                break
        except (FileNotFoundError, ProcessLookupError):
            pass
        time.sleep(0.05)

    os.unlink(log_path)
    time.sleep(0.1)

    yield {
        "mountpoint": mountpoint,
        "log_path": log_path,
        "fd_holder": fd_holder,
        "map_holder": map_holder,
        "pids": [fd_holder.holder_pid, map_holder.holder_pid],
        "allocated_bytes": blocks * 512,
        "allocated_blocks": blocks,
        "inode": inode,
    }

    for proc in [fd_holder, map_holder]:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def test_parse_aliases_and_pid_strings():
    service = DiskReclamationService()
    params = service.parse_request(
        {"mount_point": "/var/log/demo", "pids": "12, 13 14"},
        {},
    )
    assert params["mountpoint"] == "/var/log/demo"
    assert params["restart_pids"] == [12, 13, 14]
    assert params["log_only"] is False
    strict = service.parse_request(
        {"mountpoint": "/var/log/demo", "restart_pids": [], "log_only": True},
        {},
    )
    assert strict["log_only"] is True


def test_shared_deleted_log_counted_once_only_when_all_holders_listed(deleted_shared_log):
    service = DiskReclamationService()
    scenario = deleted_shared_log

    all_params = service.parse_request(
        {
            "mountpoint": str(scenario["mountpoint"]),
            "restart_pids": scenario["pids"],
            "log_only": False,
        },
        {},
    )
    assessment = service.create_assessment(all_params)

    matching = [f for f in assessment["files"] if f["inode"] == scenario["inode"]]
    assert len(matching) == 1  # same device:inode is deduplicated
    file_record = matching[0]
    assert file_record["holder_pids"] == scenario["pids"]
    assert file_record["allocated_bytes"] == scenario["allocated_bytes"]
    assert file_record["allocated_blocks_512"] == scenario["allocated_blocks"]

    if assessment["confirmable"]:
        assert assessment["status"] == "active"
        assert assessment["estimated_reclaim_bytes"] == scenario["allocated_bytes"]
        assert file_record["counted_in_estimate"] is True
    else:
        assert assessment["status"] == "unable_to_confirm"
        assert assessment["estimated_reclaim_bytes"] is None

    one_params = service.parse_request(
        {
            "mountpoint": str(scenario["mountpoint"]),
            "restart_pids": [scenario["pids"][0]],
            "log_only": False,
        },
        {},
    )
    one = service.create_assessment(one_params)
    one_file = next(f for f in one["files"] if f["inode"] == scenario["inode"])
    assert one_file["outside_restart_pids"] == [scenario["pids"][1]]
    assert one_file["counted_in_estimate"] is False
    assert one["estimated_reclaim_bytes"] in (0, None)
    assert any(h["pid"] == scenario["pids"][1] for h in one["outside_holders"])


def test_missing_proc_root_returns_unable_to_confirm(tmp_path: Path):
    mountpoint = tmp_path / "logs"
    mountpoint.mkdir()
    service = DiskReclamationService(proc_root=str(tmp_path / "missing-proc"))
    assessment = service.create_assessment(
        service.parse_request({"mountpoint": str(mountpoint), "restart_pids": []}, {})
    )
    assert assessment["status"] == "unable_to_confirm"
    assert assessment["confirmable"] is False
    assert assessment["unable_to_confirm"] is True
    assert assessment["estimated_reclaim_bytes"] is None
    assert assessment["scan_completeness"]["errors"]


def test_target_exit_makes_original_estimate_stale(deleted_shared_log):
    service = DiskReclamationService()
    scenario = deleted_shared_log
    assessment = service.create_assessment(
        service.parse_request(
            {
                "mountpoint": str(scenario["mountpoint"]),
                "restart_pids": scenario["pids"],
                "log_only": False,
            },
            {},
        )
    )

    scenario["processes"][0].terminate()
    scenario["processes"][0].wait(timeout=3)
    deadline = time.time() + 3
    while time.time() < deadline and Path(f"/proc/{scenario['pids'][0]}").exists():
        time.sleep(0.05)

    recheck = service.recheck(assessment["id"])
    codes = {reason["code"] for reason in recheck["reasons"]}
    assert "target_pid_exited" in codes
    assert "holder_removed" in codes
    assert recheck["status"] == "stale"
    assert recheck["valid"] is False

    stored = service.get_record(assessment["id"], live_check=False)
    assert stored["status"] == "stale"
    assert stored["invalidation_reasons"]


def test_mapping_only_holder_is_listed_as_outside_holder(deleted_log_with_mapping_only_holder):
    """A process holding the inode only by mmap is still a holder at creation."""
    service = DiskReclamationService()
    scenario = deleted_log_with_mapping_only_holder
    map_pid = scenario["map_holder"].holder_pid
    fd_pid = scenario["fd_holder"].holder_pid

    assessment = service.create_assessment(
        service.parse_request(
            {
                "mountpoint": str(scenario["mountpoint"]),
                "restart_pids": [fd_pid],
                "log_only": True,
            },
            {},
        )
    )
    file_record = next(f for f in assessment["files"] if f["inode"] == scenario["inode"])
    assert set(file_record["holder_pids"]) == {fd_pid, map_pid}
    assert map_pid in file_record["outside_restart_pids"]
    assert map_pid in file_record["mapping_only_holder_pids"]
    assert file_record["counted_in_estimate"] is False
    assert assessment["estimated_reclaim_bytes"] in (0, None)

    outside = [holder for holder in assessment["outside_holders"] if holder["pid"] == map_pid]
    assert outside, assessment["outside_holders"]
    assert outside[0]["fd_count"] == 0
    assert outside[0]["mapping_count"] >= 1
    assert outside[0]["mapping_only"] is True


def test_restart_list_covers_mapping_only_holder_lengths(deleted_log_with_mapping_only_holder):
    """The same inode counts once when every holder, mapped-only included, is listed."""
    service = DiskReclamationService()
    scenario = deleted_log_with_mapping_only_holder

    assessment = service.create_assessment(
        service.parse_request(
            {
                "mountpoint": str(scenario["mountpoint"]),
                "restart_pids": scenario["pids"],
                "log_only": True,
            },
            {},
        )
    )
    matching = [f for f in assessment["files"] if f["inode"] == scenario["inode"]]
    assert len(matching) == 1
    file_record = matching[0]
    assert set(file_record["holder_pids"]) == set(scenario["pids"])
    assert file_record["all_holders_in_restart_list"] is True
    # On hosts without CAP_SYS_PTRACE the map_files stat is denied, so block
    # usage for a mapping-only reference cannot be verified.
    if file_record["allocation_known"]:
        assert assessment["estimated_reclaim_bytes"] == scenario["allocated_bytes"]
        assert assessment["status"] == "active"
    else:
        assert file_record["counted_in_estimate"] is False
        assert assessment["estimated_reclaim_bytes"] is None
        assert assessment["estimate_grounded"] is False
        assert assessment["estimate_unavailable_reason"] == "allocation_unverifiable"
        assert assessment["unverifiable_allocation_files"]
        assert "无法确认" in assessment["message"]


def test_new_assessment_discovers_open_fd_and_reattaches_mapping(
    deleted_log_with_mapping_only_holder,
):
    """Creation discovers the file from an FD; the mapping-only PID is merged in."""
    service = DiskReclamationService()
    scenario = deleted_log_with_mapping_only_holder
    assessment = service.create_assessment(
        service.parse_request(
            {
                "mountpoint": str(scenario["mountpoint"]),
                "restart_pids": scenario["pids"],
                "log_only": True,
            },
            {},
        )
    )
    file_record = next(f for f in assessment["files"] if f["inode"] == scenario["inode"])
    assert file_record["discovered_via"] == "open_fd"
    mapping_only = [
        holder for holder in file_record["holders"] if holder["pid"] == scenario["map_holder"].holder_pid
    ]
    assert mapping_only and mapping_only[0]["mappings"]


def _start_closeable_holder(log_path: Path, tmp_path: Path) -> subprocess.Popen:
    """FD holder with an mmap that closes its FD on demand (writes "close")."""
    script = tmp_path / f"closeable-{os.getpid()}-{time.time_ns()}.py"
    script.write_text(
        "import ctypes, os, sys, time\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "libc.mmap.restype = ctypes.c_void_p\n"
        "libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,"
        " ctypes.c_int, ctypes.c_int, ctypes.c_long]\n"
        f"fd = os.open({str(log_path)!r}, os.O_RDWR)\n"
        "address = libc.mmap(None, 4096, 1, 1, fd, 0)\n"
        "assert address != ctypes.c_void_p(-1).value, ctypes.get_errno()\n"
        "print(os.getpid(), fd, flush=True)\n"
        "for line in sys.stdin:\n"
        "    if line.strip() == 'close':\n"
        "        os.close(fd)\n"
        "        print('closed', flush=True)\n"
        "    elif line.strip() == 'quit':\n"
        "        break\n",
        encoding="utf-8",
    )
    proc = subprocess.Popen(
        [sys.executable, str(script)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    pid_text, fd_text = proc.stdout.readline().split()
    proc.holder_pid = int(pid_text)  # type: ignore[attr-defined]
    proc.holder_fd = int(fd_text)  # type: ignore[attr-defined]
    return proc


def _close_fd(proc: subprocess.Popen) -> None:
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write("close\n")
    proc.stdin.flush()
    assert proc.stdout.readline().strip() == "closed"


def _quit(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    if proc.stdin is not None:
        try:
            proc.stdin.write("quit\n")
            proc.stdin.flush()
        except (BrokenPipeError, ValueError):
            pass
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=3)


@pytest.fixture
def deleted_log_allowed_to_close_fd(tmp_path: Path):
    """One process maps the log and can close its FD mid-test."""
    mountpoint = tmp_path / "logmount-close"
    mountpoint.mkdir()
    log_path = mountpoint / "shared.log"
    size = 2 * 1024 * 1024

    with open(log_path, "wb") as handle:
        handle.write(b"log-line\n" * 1024)
        handle.flush()
        os.fsync(handle.fileno())
        os.posix_fallocate(handle.fileno(), 0, size)
        blocks = os.fstat(handle.fileno()).st_blocks

    holder = _start_closeable_holder(log_path, tmp_path)
    inode = os.stat(log_path).st_ino
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            if os.stat(f"/proc/{holder.holder_pid}/fd/{holder.holder_fd}").st_ino == inode:
                break
        except FileNotFoundError:
            pass
        time.sleep(0.05)

    os.unlink(log_path)
    time.sleep(0.1)

    yield {
        "mountpoint": mountpoint,
        "log_path": log_path,
        "holder": holder,
        "pids": [holder.holder_pid],
        "allocated_bytes": blocks * 512,
        "allocated_blocks": blocks,
        "inode": inode,
    }

    _quit(holder)


def test_closing_fd_while_mapping_remains_keeps_original_estimate(
    deleted_log_allowed_to_close_fd,
):
    """The holder, file size, and allocation are unchanged; only the FD closed.

    The file must therefore stay listed and must not be reported as gone.  If
    the surviving mapping's block count cannot be re-verified (no PTRACE), the
    current release figure is null with a reason, and the record is not marked
    stale.
    """
    service = DiskReclamationService()
    scenario = deleted_log_allowed_to_close_fd
    pid = scenario["holder"].holder_pid

    assessment = service.create_assessment(
        service.parse_request(
            {"mountpoint": str(scenario["mountpoint"]), "restart_pids": [pid], "log_only": True},
            {},
        )
    )
    assert assessment["status"] == "active"

    _close_fd(scenario["holder"])
    time.sleep(0.15)

    recheck = service.recheck(assessment["id"])
    codes = {reason["code"] for reason in recheck["reasons"]}
    assert "relevant_file_no_longer_open" not in codes
    assert "holder_removed" not in codes
    assert "holder_added" not in codes
    current = next(
        f for f in recheck["current_estimate"]["files"] if f["inode"] == scenario["inode"]
    )
    assert current["holder_pids"] == [pid]
    assert current["mapping_only_holder_pids"] == [pid]
    if current["allocation_known"]:
        assert recheck["status"] == "active"
        assert recheck["current_estimate"]["estimated_reclaim_bytes"] == scenario["allocated_bytes"]
    else:
        assert recheck["status"] == "unable_to_confirm"
        assert recheck["valid"] is None
        assert recheck["current_estimate"]["estimated_reclaim_bytes"] is None
        assert recheck["current_estimate"]["estimate_unavailable_reason"] == "allocation_unverifiable"
        assert "无法确认" in recheck["message"]
    assert recheck["original_estimate"]["estimated_reclaim_bytes"] == scenario["allocated_bytes"]
    assert service.get_record(assessment["id"], live_check=False)["status"] != "stale"


def test_mapping_only_holder_counts_once_and_is_never_double_counted(
    deleted_log_with_mapping_only_holder,
):
    assessment_service = DiskReclamationService()
    scenario = deleted_log_with_mapping_only_holder
    assessment = assessment_service.create_assessment(
        assessment_service.parse_request(
            {
                "mountpoint": str(scenario["mountpoint"]),
                "restart_pids": scenario["pids"],
                "log_only": True,
            },
            {},
        )
    )
    matching = [f for f in assessment["files"] if f["inode"] == scenario["inode"]]
    assert len(matching) == 1
    holder_pids = matching[0]["holder_pids"]
    assert len(holder_pids) == len(set(holder_pids)) == 2
    if assessment["estimated_reclaim_bytes"] is not None:
        assert assessment["estimated_reclaim_bytes"] == scenario["allocated_bytes"]
