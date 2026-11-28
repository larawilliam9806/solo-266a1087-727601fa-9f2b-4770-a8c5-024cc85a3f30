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
