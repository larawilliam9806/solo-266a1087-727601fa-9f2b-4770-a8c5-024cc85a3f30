"""Assessment creation, comparison, and invalidation logic."""

from __future__ import annotations

import os
import threading
import uuid
from typing import Any

from .procfs import iso_now, read_boot_id, read_pid_identity, scan_deleted_regular_files


class AssessmentError(Exception):
    def __init__(self, status_code: int, code: str, message: str, details: dict[str, Any] | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details or {}


class DiskReclamationService:
    def __init__(self, proc_root: str | None = None) -> None:
        self.proc_root = proc_root or os.environ.get("PROC_ROOT", "/proc")
        self._lock = threading.RLock()
        self._records: dict[str, dict[str, Any]] = {}
        self._snapshots: dict[str, dict[str, Any]] = {}

    # ------------------------------------------------------------------
    # Request/response helpers
    # ------------------------------------------------------------------
    @staticmethod
    def normalize_pids(value: Any) -> list[int]:
        if value is None:
            return []

        if isinstance(value, dict):
            value = value.get("pids") or value.get("pid") or value.get("ids")

        raw_items: list[Any]
        if isinstance(value, bool):
            raise ValueError("PID must be a positive integer")
        if isinstance(value, int):
            raw_items = [value]
        elif isinstance(value, str):
            raw_items = [part for part in value.replace(",", " ").split() if part]
        elif isinstance(value, (list, tuple, set)):
            raw_items = list(value)
        else:
            raise ValueError("restart_pids must be an integer or list of positive integers")

        pids: set[int] = set()
        for original_item in raw_items:
            item = original_item
            if isinstance(item, dict):
                item = item.get("pid") or item.get("PID") or item.get("process_id") or item.get("id")
            if isinstance(item, bool):
                raise ValueError("PID must be a positive integer")
            if isinstance(item, int):
                pid = item
            elif isinstance(item, str) and item.strip().lstrip("-").isdigit():
                pid = int(item.strip())
            else:
                raise ValueError(f"invalid PID: {item!r}")
            if pid <= 0:
                raise ValueError(f"PID must be positive: {pid}")
            pids.add(pid)
        return sorted(pids)

    @staticmethod
    def _as_bool(value: Any, default: bool = False) -> bool:
        if value is None:
            return default
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            return bool(value)
        if isinstance(value, str):
            return value.strip().lower() in {"1", "true", "yes", "y", "on", "是"}
        return bool(value)

    def parse_request(self, payload: Any, query: Any | None = None) -> dict[str, Any]:
        body = payload if isinstance(payload, dict) else {}
        query = query or {}

        def first(*keys: str) -> Any:
            for source in (body, query):
                if hasattr(source, "get"):
                    for key in keys:
                        value = source.get(key)
                        if value is not None and value != "":
                            return value
            return None

        mountpoint = first(
            "mountpoint",
            "mount_point",
            "mountPoint",
            "mount_path",
            "mountPath",
            "mount_point_path",
            "mountPointPath",
            "mount_dir",
            "mountDir",
            "mount",
            "path",
            "directory",
            "target",
            "挂载点",
        )
        if (not mountpoint or not isinstance(mountpoint, str)) and isinstance(body.get("mount"), dict):
            mountpoint = body["mount"].get("point") or body["mount"].get("path")
        if not mountpoint or not isinstance(mountpoint, str):
            raise AssessmentError(
                422,
                "missing_mountpoint",
                "请填写挂载点 mountpoint，例如 /var/log/demo 或 /",
            )

        pid_value = first(
            "restart_pids",
            "restartPids",
            "restart_pid",
            "pids",
            "pid",
            "target_pids",
            "targetPids",
            "pids_to_restart",
            "planned_restart_pids",
            "restartPidList",
            "restart_list",
            "PIDs",
            "拟重启PID",
            "重启PID",
            "拟重启 PID",
        )
        if pid_value is None and isinstance(body.get("restart"), dict):
            restart = body["restart"]
            pid_value = restart.get("pids") or restart.get("pid") or restart.get("restart_pids")
        try:
            pids = self.normalize_pids(pid_value)
        except ValueError as exc:
            raise AssessmentError(422, "invalid_restart_pids", str(exc)) from exc

        raw_include_non_logs = first(
            "include_non_logs", "includeNonLogs", "all_regular_files", "allFiles"
        )
        raw_log_only = first("log_only", "logOnly", "only_logs")
        if raw_log_only is not None:
            log_only = self._as_bool(raw_log_only, False)
            include_non_logs = not log_only
        elif raw_include_non_logs is not None:
            include_non_logs = self._as_bool(raw_include_non_logs, False)
            log_only = not include_non_logs
        else:
            # Default to the whole supplied mount scope; every result is
            # flagged with log_like for callers that want stricter filtering.
            log_only = False
            include_non_logs = True

        return {
            "mountpoint": mountpoint,
            "restart_pids": pids,
            "log_only": log_only,
            "include_non_logs": include_non_logs,
        }

    # ------------------------------------------------------------------
    # Assessment construction
    # ------------------------------------------------------------------
    def _validate_mountpoint(self, mountpoint: str) -> str:
        expanded = os.path.expanduser(mountpoint)
        absolute = os.path.abspath(expanded)
        try:
            st = os.stat(absolute)
        except FileNotFoundError as exc:
            raise AssessmentError(
                400,
                "mountpoint_not_found",
                f"挂载点不存在或当前容器不可见：{mountpoint}",
                {"mountpoint": mountpoint},
            ) from exc
        except OSError as exc:
            raise AssessmentError(
                400,
                "mountpoint_unreadable",
                f"无法读取挂载点 {mountpoint}：{exc}",
                {"mountpoint": mountpoint},
            ) from exc
        if not os.path.isdir(absolute):
            raise AssessmentError(
                400,
                "mountpoint_not_directory",
                f"挂载点必须是目录：{mountpoint}",
                {"mountpoint": mountpoint},
            )
        if not os.path.ismount(absolute):
            # Not fatal: an operator may supply a log directory rather than the
            # filesystem root.  The scan uses path-prefix semantics.
            pass
        return os.path.realpath(absolute) if os.path.islink(absolute) else absolute

    def _target_identities(self, pids: list[int]) -> list[dict[str, Any]]:
        boot_id = read_boot_id(self.proc_root)
        targets: list[dict[str, Any]] = []
        for pid in pids:
            identity = read_pid_identity(pid, self.proc_root, boot_id)
            data = identity.to_dict()
            data["planned_for_restart"] = True
            if identity.is_terminated:
                raise AssessmentError(
                    409,
                    "restart_pid_not_running",
                    f"拟重启 PID {pid} 当前不存在或已退出（可能为等待回收的 zombie）；请先确认 PID，避免按复用后的 PID 误判",
                    {"pid": pid},
                )
            if identity.error_code or identity.start_time_ticks is None:
                raise AssessmentError(
                    409,
                    "restart_pid_identity_unreadable",
                    f"无法确认拟重启 PID {pid} 的启动时间/进程身份，因此不能可靠识别 PID 复用或保证持有者枚举完整：{identity.error_message}",
                    {"pid": pid, "error": identity.error_message},
                )
            targets.append(data)
        return targets

    @staticmethod
    def _error_pids(scan: dict[str, Any]) -> set[int]:
        return {int(error["pid"]) for error in scan.get("errors", []) if error.get("pid") is not None}

    def _select_files(self, scan: dict[str, Any], *, log_only: bool) -> list[dict[str, Any]]:
        files = scan.get("files", [])
        if log_only:
            return [file for file in files if file.get("log_like")]
        return list(files)

    def _assess_file(
        self,
        file_record: dict[str, Any],
        restart_set: set[int],
        scan_complete: bool,
    ) -> dict[str, Any]:
        holder_pids = list(file_record.get("holder_pids", []))
        holder_set = set(holder_pids)
        outside_pids = sorted(holder_set - restart_set)
        observed_all_planned = bool(holder_set) and not outside_pids
        allocation_consistent = bool(file_record.get("allocation_consistent", True))
        allocation_known = bool(file_record.get("allocation_known", True))
        allocated_bytes = file_record.get("allocated_bytes")
        allocated_blocks = file_record.get("allocated_blocks_512")
        nlink = file_record.get("nlink")
        nlink_verified = nlink is not None
        holders = file_record.get("holders", [])
        mapping_only_pids = [holder["pid"] for holder in holders if not holder.get("has_open_fd")]

        not_counted_reasons: list[str] = []
        if outside_pids:
            not_counted_reasons.append("has_holders_outside_restart_list")
        if nlink is not None and nlink > 0:
            not_counted_reasons.append("remaining_directory_link")
        if not nlink_verified:
            not_counted_reasons.append("nlink_unverified")
        if not allocation_consistent:
            not_counted_reasons.append("allocation_changed_during_scan")
        if not allocation_known:
            not_counted_reasons.append("allocation_unverifiable")
        if not scan_complete:
            not_counted_reasons.append("holder_enumeration_incomplete")

        releasable = (
            scan_complete
            and allocation_consistent
            and allocation_known
            and observed_all_planned
            and nlink == 0
        )

        assessed = dict(file_record)
        assessed.update(
            {
                "bytes": allocated_bytes,
                "blocks": allocated_blocks,
                "size_bytes": allocated_bytes,
                "reclaim_bytes": allocated_bytes if releasable else 0,
                "allocated_disk_bytes": allocated_bytes,
                "allocated_disk_blocks_512": allocated_blocks,
                "allocation_known": allocation_known,
                "holder_count": len(holder_pids),
                "all_holders_in_restart_list": observed_all_planned,
                "all_holders_confirmed": scan_complete,
                "outside_restart_pids": outside_pids,
                "outside_holders": [
                    holder for holder in holders if holder["pid"] in outside_pids
                ],
                "mapping_only_holder_pids": mapping_only_pids,
                "has_mapping_only_holders": bool(mapping_only_pids),
                "has_open_fd_holders": any(holder.get("has_open_fd") for holder in holders),
                "releasable_if_listed_pids_restart": releasable,
                "counted_in_estimate": releasable,
                "not_counted_reasons": not_counted_reasons,
                "reclaimable_bytes_if_all_holders_restart": (
                    allocated_bytes
                    if observed_all_planned and allocation_consistent and allocation_known
                    else 0 if allocation_known else None
                ),
            }
        )
        return assessed

    def _build_view(
        self,
        scan: dict[str, Any],
        restart_pids: list[int],
        *,
        log_only: bool,
    ) -> dict[str, Any]:
        restart_set = set(restart_pids)
        selected = self._select_files(scan, log_only=log_only)
        assessed_files = [self._assess_file(file_record, restart_set, scan["complete"]) for file_record in selected]
        assessed_files.sort(key=lambda item: (item["display_path"], item["file_key"]))

        outside_holders: list[dict[str, Any]] = []
        for file_record in assessed_files:
            for holder in file_record.get("outside_holders", []):
                outside_holders.append(
                    {
                        "file_key": file_record["file_key"],
                        "display_path": file_record["display_path"],
                        "pid": holder["pid"],
                        "fd_count": len(holder.get("fds", [])),
                        "fds": [item["fd"] for item in holder.get("fds", [])],
                        "mapping_count": len(holder.get("mappings", [])),
                        "mapped_ranges": [
                            {
                                "start": item["start"],
                                "end": item["end"],
                                "length_bytes": item.get("length_bytes"),
                            }
                            for item in holder.get("mappings", [])
                        ],
                        "has_open_fd": bool(holder.get("has_open_fd")),
                        "has_mapping": bool(holder.get("has_mapping")),
                        "mapping_only": bool(holder.get("has_mapping")) and not holder.get("has_open_fd"),
                        "comm": holder.get("comm"),
                        "start_time_ticks": holder.get("start_time_ticks"),
                    }
                )

        complete = bool(scan["complete"])
        releasable_files = [item for item in assessed_files if item["counted_in_estimate"]]
        # A file whose allocation cannot be verified (a pure memory mapping with
        # no /proc/<pid>/map_files access) would otherwise contribute to the
        # total, so the total must be null.  Such a file is still listed; it is
        # simply not counted, and the reason says why.
        unverifiable_counted_files = [
            item
            for item in assessed_files
            if not item.get("allocation_known")
            and item.get("all_holders_in_restart_list")
            and not item.get("outside_restart_pids")
        ]
        estimate_grounded = complete and not unverifiable_counted_files
        total_bytes = (
            sum(item["allocated_bytes"] for item in releasable_files)
            if estimate_grounded
            else None
        )
        total_blocks = (
            sum(item["allocated_blocks_512"] for item in releasable_files)
            if estimate_grounded
            else None
        )
        for item in unverifiable_counted_files:
            item["counted_in_estimate"] = False
            if "allocation_unverifiable" not in item["not_counted_reasons"]:
                item["not_counted_reasons"].append("allocation_unverifiable")
        unverifiable_allocation_files = [
            {
                "file_key": item["file_key"],
                "display_path": item["display_path"],
                "holder_pids": item["holder_pids"],
                "counted_in_estimate": item["counted_in_estimate"],
                "affects_estimate": item in unverifiable_counted_files,
                "reason": "allocation_unverifiable",
                "message": (
                    "该文件当前仅有内存映射引用，无法从 /proc/<pid>/maps 读出大小/分配块，"
                    "且 /proc/<pid>/map_files 不可访问，无法核实 st_blocks；"
                    + (
                        "全部持有者所在进程均需重启后才可能释放，因此本次预计释放量返回空值。"
                        if item in unverifiable_counted_files
                        else "由于仍有名单外持有者，该文件本就不计入预计释放量。"
                    )
                ),
                "details": item.get("allocation_unverifiable_reasons", []),
            }
            for item in assessed_files
            if not item.get("allocation_known")
        ]
        estimate_unavailable_reason: str | None = None
        if not complete:
            estimate_unavailable_reason = "holder_enumeration_incomplete"
        elif unverifiable_counted_files:
            estimate_unavailable_reason = "allocation_unverifiable"

        return {
            "files": assessed_files,
            "outside_holders": outside_holders,
            "estimated_reclaim_bytes": total_bytes,
            "estimated_reclaim_blocks_512": total_blocks,
            "reclaim_bytes": total_bytes,
            "reclaimable_bytes": total_bytes,
            "reclaimable_blocks_512": total_blocks,
            "estimated_disk_bytes": total_bytes,
            "estimated_disk_blocks_512": total_blocks,
            "estimated_release_bytes": total_bytes,
            "release_bytes": total_bytes,
            "estimate_grounded": estimate_grounded,
            "estimate_unavailable_reason": estimate_unavailable_reason,
            "releasable_file_count": len(releasable_files),
            "deleted_regular_file_count": len(scan.get("files", [])),
            "deleted_log_count": sum(1 for item in scan.get("files", []) if item.get("log_like")),
            "selected_file_count": len(assessed_files),
            "mapping_only_file_count": sum(
                1 for item in assessed_files if item.get("has_mapping_only_holders")
            ),
            "unverifiable_allocation_files": unverifiable_allocation_files,
            "scan_completeness": {
                "complete": complete,
                "scanned_pid_count": scan.get("pid_count"),
                "errors": scan.get("errors", []),
                "warnings": scan.get("warnings", []),
            },
            "filesystem": scan.get("filesystem"),
        }

    def create_assessment(self, params: dict[str, Any]) -> dict[str, Any]:
        requested_mountpoint = params["mountpoint"]
        mountpoint = self._validate_mountpoint(requested_mountpoint)
        pids = list(params["restart_pids"])
        log_only = bool(params["log_only"])

        targets = self._target_identities(pids)
        scan = scan_deleted_regular_files(mountpoint, self.proc_root, only_logs=False)
        view = self._build_view(scan, pids, log_only=log_only)
        allocation_unknown = view.get("estimate_unavailable_reason") == "allocation_unverifiable"
        complete = (
            bool(scan["complete"])
            and bool(view.get("estimate_grounded"))
            and all(t.get("start_time_ticks") is not None for t in targets)
        )
        now = iso_now()
        assessment_id = "asmt_" + uuid.uuid4().hex[:16]

        if complete:
            status = "active"
            valid: bool | None = True
            message = (
                f"已确认全部持有者；若重启 PID {pids or '[]'}，"
                f"预计释放 {view['estimated_reclaim_bytes']} 字节（按 st_blocks×512 计算，同一 inode 只计一次）。"
            )
        else:
            status = "unable_to_confirm"
            valid = None
            if allocation_unknown:
                message = (
                    "无法确认磁盘块占用：部分文件的持有者仅有内存映射引用，无法核实其分配块数，"
                    "因此本次预计释放量返回空值；请检查 unverifiable_allocation_files 与 scan_completeness.errors。"
                )
            else:
                message = "无法确认全部持有者或磁盘块占用，因此不给出来源可靠的预计释放量；请检查 scan_completeness.errors。"

        record: dict[str, Any] = {
            "id": assessment_id,
            "status": status,
            "estimate_status": status,
            "result": status,
            "confirmation_status": "confirmed" if complete else "incomplete",
            "all_holders_found": bool(scan["complete"]),
            "allocation_verified": not allocation_unknown,
            "can_confirm": complete,
            "confirmable": complete,
            "valid": valid,
            "message": message,
            "mountpoint": mountpoint,
            "requested_mountpoint": requested_mountpoint,
            "restart_pids": pids,
            "log_only": log_only,
            "include_non_logs": bool(params.get("include_non_logs")),
            "created_at": now,
            "checked_at": now,
            "invalidated_at": None,
            "invalidation_reasons": [],
            "targets": targets,
            "rechecks": [],
            "latest_recheck": None,
            **view,
        }

        snapshot_files = {
            file_record["file_key"]: {
                "file_key": file_record["file_key"],
                "display_path": file_record["display_path"],
                "allocated_bytes": file_record["allocated_bytes"],
                "allocated_blocks_512": file_record["allocated_blocks_512"],
                "allocation_known": bool(file_record.get("allocation_known", True)),
                "logical_size_bytes": file_record["logical_size_bytes"],
                "nlink": file_record["nlink"],
                "holder_identities": file_record["holder_identities"],
                "open_fd_holder_pids": [
                    holder["pid"] for holder in file_record.get("holders", []) if holder.get("has_open_fd")
                ],
                "mapping_only_holder_pids": [
                    holder["pid"]
                    for holder in file_record.get("holders", [])
                    if holder.get("has_mapping") and not holder.get("has_open_fd")
                ],
            }
            for file_record in view["files"]
        }
        snapshot = {
            "created_at": now,
            "mountpoint": mountpoint,
            "log_only": log_only,
            "targets": {
                str(target["pid"]): {
                    "start_time_ticks": target["start_time_ticks"],
                    "boot_id": target.get("boot_id"),
                    "identity_signature": target.get("identity_signature"),
                    "comm": target.get("comm"),
                }
                for target in targets
            },
            "files": snapshot_files,
            "selected_file_keys": list(snapshot_files),
        }

        with self._lock:
            self._records[assessment_id] = record
            self._snapshots[assessment_id] = snapshot

        return self.present(record)

    # ------------------------------------------------------------------
    # Retrieval and rechecking
    # ------------------------------------------------------------------
    def present(self, record: dict[str, Any]) -> dict[str, Any]:
        # Records are plain JSON-safe dictionaries; return a shallow copy so
        # callers cannot mutate service state through nested references easily.
        result = dict(record)
        result["result"] = result.get("status")
        result["state"] = result.get("status")
        result["status_zh"] = {
            "active": "评估有效",
            "stale": "原估计已失效",
            "unable_to_confirm": "无法确认",
        }.get(result.get("status"), result.get("status"))
        result["is_valid"] = result.get("valid")
        result["validity"] = "valid" if result.get("valid") is True else "invalid" if result.get("valid") is False else "unknown"
        result["validity_status"] = result["validity"]
        result["can_confirm"] = result.get("confirmable")
        result["unable_to_confirm"] = result.get("status") == "unable_to_confirm" or result.get("confirmable") is False
        result["stale"] = result.get("status") == "stale"
        result["outdated"] = result.get("status") == "stale"
        result["invalid"] = result.get("status") == "stale" or result.get("valid") is False
        result["assessment_url"] = f"/assessments/{record['id']}"
        result["recheck_url"] = f"/assessments/{record['id']}/recheck"
        return result

    def get_record(self, assessment_id: str, *, live_check: bool = False) -> dict[str, Any]:
        with self._lock:
            record = self._records.get(assessment_id)
        if record is None:
            raise AssessmentError(404, "assessment_not_found", f"评估记录不存在：{assessment_id}")

        if live_check:
            # Perform the same comparison as the explicit recheck endpoint,
            # but return the assessment resource itself for stable GET schemas.
            self.recheck(assessment_id, append_history=False)
            with self._lock:
                return self.present(record)

        with self._lock:
            return self.present(record)

    def watch_once(self) -> None:
        """Refresh non-stale records once; intended for an optional daemon."""
        with self._lock:
            assessment_ids = [
                assessment_id
                for assessment_id, record in self._records.items()
                if record.get("status") != "stale"
            ]
        for assessment_id in assessment_ids:
            try:
                self.recheck(assessment_id, append_history=False)
            except AssessmentError:
                # Record may have been removed by another caller; monitoring is
                # best-effort and must never crash the API process.
                continue

    def list_records(self) -> list[dict[str, Any]]:
        with self._lock:
            records = list(self._records.values())
        return [
            {
                "id": record["id"],
                "status": record["status"],
                "confirmable": record["confirmable"],
                "valid": record["valid"],
                "mountpoint": record["mountpoint"],
                "restart_pids": record["restart_pids"],
                "estimated_reclaim_bytes": record["estimated_reclaim_bytes"],
                "created_at": record["created_at"],
                "checked_at": record["checked_at"],
                "invalidated_at": record["invalidated_at"],
            }
            for record in sorted(records, key=lambda item: item["created_at"], reverse=True)
        ]

    def recheck(
        self,
        assessment_id: str,
        *,
        append_history: bool = True,
        proc_root: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            record = self._records.get(assessment_id)
            snapshot = self._snapshots.get(assessment_id)
        if record is None or snapshot is None:
            raise AssessmentError(404, "assessment_not_found", f"评估记录不存在：{assessment_id}")

        root = proc_root or self.proc_root
        now = iso_now()
        pids = list(record["restart_pids"])
        log_only = bool(record.get("log_only", True))

        reasons: list[dict[str, Any]] = []
        target_checks: list[dict[str, Any]] = []
        verification_errors: list[dict[str, Any]] = []
        current_boot_id = read_boot_id(root)

        # 1) Check every PID that the operator planned to restart.  Start time
        # is the key defense against PID reuse.
        for pid_text, old_identity in snapshot["targets"].items():
            pid = int(pid_text)
            current = read_pid_identity(pid, root, current_boot_id)
            current_data = current.to_dict()
            current_data["planned_for_restart"] = True
            target_checks.append(current_data)

            if current.is_terminated:
                reasons.append(
                    {
                        "code": "target_pid_exited",
                        "severity": "invalid",
                        "pid": pid,
                        "process_state": current.state,
                        "message": f"拟重启目标 PID {pid} 已退出或成为 zombie（state={current.state or 'gone'}），原评估基于的进程集合已变化，估计失效。",
                        "observed_at": now,
                    }
                )
            elif current.error_code or current.start_time_ticks is None:
                verification_errors.append(
                    {
                        "code": "target_identity_unreadable",
                        "pid": pid,
                        "message": current.error_message or f"无法读取 PID {pid} 的启动时间",
                    }
                )
            else:
                boot_changed = (
                    old_identity.get("boot_id")
                    and current.boot_id
                    and old_identity.get("boot_id") != current.boot_id
                )
                start_changed = old_identity.get("start_time_ticks") != current.start_time_ticks
                if boot_changed or start_changed:
                    reasons.append(
                        {
                            "code": "target_pid_reused",
                            "severity": "invalid",
                            "pid": pid,
                            "message": (
                                f"PID {pid} 已被复用：原进程启动时刻 "
                                f"{old_identity.get('start_time_ticks')}，当前为 "
                                f"{current.start_time_ticks}；原估计失效。"
                            ),
                            "old_identity": old_identity,
                            "new_identity": current_data,
                            "observed_at": now,
                        }
                    )

        # 2) Rescan all holders and allocations.  The original device:inode
        # keys stay in scope so a file whose last FD was closed but which is
        # still mapped by a process remains visible instead of looking gone.
        tracked_keys = set(snapshot.get("files", {}))
        scan = scan_deleted_regular_files(
            snapshot["mountpoint"], root, only_logs=False, tracked_keys=tracked_keys
        )
        current_view = self._build_view(scan, pids, log_only=log_only)
        current_files = {item["file_key"]: item for item in current_view["files"]}
        old_files: dict[str, dict[str, Any]] = snapshot["files"]
        error_pids = self._error_pids(scan)

        # 3) Compare each file from the original estimate.
        for key, old_file in old_files.items():
            new_file = current_files.get(key)
            path = old_file.get("display_path")

            if new_file is None:
                if scan["complete"]:
                    reasons.append(
                        {
                            "code": "relevant_file_no_longer_open",
                            "severity": "invalid",
                            "file_key": key,
                            "display_path": path,
                            "message": f"相关文件 {path} 已无打开的 FD 且无内存映射，原估计失效。",
                            "observed_at": now,
                        }
                    )
                else:
                    verification_errors.append(
                        {
                            "code": "original_file_missing_during_incomplete_scan",
                            "file_key": key,
                            "display_path": path,
                            "message": f"扫描不完整且未找到原相关文件 {path}，无法确认持有者是否已全部变化。",
                        }
                    )
                continue

            new_allocation_known = bool(new_file.get("allocation_known", True))
            old_allocation_known = bool(old_file.get("allocation_known", True))
            if not new_allocation_known and old_allocation_known:
                # A deleted file now referenced only by a memory mapping can no
                # longer be sized from st_blocks in this scan.  Do not claim it
                # vanished (it is still listed) and do not guess its allocation.
                verification_errors.append(
                    {
                        "code": "allocation_unverifiable",
                        "file_key": key,
                        "display_path": path,
                        "pid": (new_file.get("holder_pids") or [None])[0],
                        "message": (
                            f"文件 {path} 当前仅有内存映射引用，且无法读取其分配块数，"
                            "不能核实原估计是否仍有效，也不能给出来源可靠的当前释放量。"
                        ),
                        "details": new_file.get("allocation_unverifiable_reasons", []),
                    }
                )
            elif (
                old_allocation_known
                and new_allocation_known
                and old_file.get("allocated_blocks_512") != new_file.get("allocated_blocks_512")
            ):
                reasons.append(
                    {
                        "code": "allocation_changed",
                        "severity": "invalid",
                        "file_key": key,
                        "display_path": path,
                        "message": (
                            f"文件 {path} 的实际分配块已变化："
                            f"{old_file.get('allocated_blocks_512')} -> "
                            f"{new_file.get('allocated_blocks_512')} 个 512B 块，原估计失效。"
                        ),
                        "old_allocated_bytes": old_file.get("allocated_bytes"),
                        "new_allocated_bytes": new_file.get("allocated_bytes"),
                        "observed_at": now,
                    }
                )
            # Only compare values that were actually observed in this pass;
            # a null on either side means "not readable", not "changed".
            old_size = old_file.get("logical_size_bytes")
            new_size = new_file.get("logical_size_bytes")
            if (
                old_allocation_known
                and new_allocation_known
                and old_size is not None
                and new_size is not None
                and old_size != new_size
            ):
                reasons.append(
                    {
                        "code": "logical_size_changed",
                        "severity": "invalid",
                        "file_key": key,
                        "display_path": path,
                        "message": (
                            f"文件 {path} 的大小/占用已变化："
                            f"{old_file.get('logical_size_bytes')} -> "
                            f"{new_file.get('logical_size_bytes')} 字节，原估计失效。"
                        ),
                        "old_logical_size_bytes": old_file.get("logical_size_bytes"),
                        "new_logical_size_bytes": new_file.get("logical_size_bytes"),
                        "observed_at": now,
                    }
                )

            old_holders = old_file.get("holder_identities", {})
            new_holders = new_file.get("holder_identities", {})

            for pid_text, old_holder in old_holders.items():
                pid = int(pid_text)
                if pid_text not in new_holders:
                    if pid in error_pids:
                        verification_errors.append(
                            {
                                "code": "holder_scan_incomplete",
                                "file_key": key,
                                "display_path": path,
                                "pid": pid,
                                "message": f"持有者 PID {pid} 本次无法完整检查，不能确认其是否仍持有 {path}。",
                            }
                        )
                    else:
                        reasons.append(
                            {
                                "code": "holder_removed",
                                "severity": "invalid",
                                "file_key": key,
                                "display_path": path,
                                "pid": pid,
                                "message": f"文件 {path} 的持有者 PID {pid} 已关闭该文件（FD 与内存映射均无）或退出，持有者集合发生变化，原估计失效。",
                                "observed_at": now,
                            }
                        )
                else:
                    new_holder = new_holders[pid_text]
                    if old_holder.get("start_time_ticks") != new_holder.get("start_time_ticks") or (
                        old_holder.get("boot_id")
                        and new_holder.get("boot_id")
                        and old_holder.get("boot_id") != new_holder.get("boot_id")
                    ):
                        reasons.append(
                            {
                                "code": "holder_pid_reused",
                                "severity": "invalid",
                                "file_key": key,
                                "display_path": path,
                                "pid": pid,
                                "message": f"持有者 PID {pid} 已被复用，不再是原进程，原估计失效。",
                                "old_identity": old_holder,
                                "new_identity": new_holder,
                                "observed_at": now,
                            }
                        )

            for pid_text in new_holders:
                if pid_text not in old_holders:
                    reasons.append(
                        {
                            "code": "holder_added",
                            "severity": "invalid",
                            "file_key": key,
                            "display_path": path,
                            "pid": int(pid_text),
                            "message": f"文件 {path} 出现新的持有者 PID {pid_text}，原估计失效。",
                            "observed_at": now,
                        }
                    )

        # 4) A newly appeared selected deleted file changes the complete set
        # that the operator was assessing.
        for key, new_file in current_files.items():
            if key not in old_files:
                reasons.append(
                    {
                        "code": "new_relevant_file",
                        "severity": "invalid",
                        "file_key": key,
                        "display_path": new_file.get("display_path"),
                        "message": f"挂载点下出现新的已删打开日志/文件 {new_file.get('display_path')}，原评估集合已变化。",
                        "observed_at": now,
                    }
                )

        confirmable = bool(scan["complete"]) and not verification_errors
        invalid = bool(reasons)
        original_was_unable = record.get("estimate_status") == "unable_to_confirm"
        denominator_dropped = any(
            error.get("code") == "allocation_unverifiable" for error in verification_errors
        )

        if invalid:
            status = "stale"
            valid: bool | None = False
            if confirmable:
                message = f"原估计已失效：发现 {len(reasons)} 项可确认变化。"
            else:
                message = (
                    f"原估计已失效：发现 {len(reasons)} 项变化；同时持有者扫描不完整，"
                    "无法确认是否还存在其他持有者或变化。"
                )
        elif not confirmable:
            status = "unable_to_confirm"
            valid = None
            if denominator_dropped:
                message = (
                    "无法确认：原相关文件当前仅剩内存映射引用，无法核实其分配块数，"
                    "因此当前释放量返回空值并保留原估计；原估计未被证实失效。"
                )
            else:
                message = "无法确认全部持有者或进程身份，因此本次复查不能确认原估计仍有效。"
        elif original_was_unable:
            status = "unable_to_confirm"
            valid = None
            message = "原始评估未能确认全部持有者；本次扫描已完整，请重新创建评估以取得预计释放量。"
        else:
            status = "active"
            valid = True
            message = "复查通过：目标进程身份、相关文件持有者和实际分配块均未变化，原估计仍有效。"

        if not confirmable and not message.startswith("无法确认"):
            message = "无法确认：" + message

        recheck_report = {
            "checked_at": now,
            "status": status,
            "result": status,
            "state": status,
            "status_zh": {
                "active": "评估有效",
                "stale": "原估计已失效",
                "unable_to_confirm": "无法确认",
            }.get(status, status),
            "confirmation_status": "confirmed" if confirmable else "incomplete",
            "all_holders_found": bool(scan["complete"]),
            "estimate_grounded": current_view["estimate_grounded"],
            "estimate_unavailable_reason": current_view["estimate_unavailable_reason"],
            "can_confirm": confirmable,
            "valid": valid,
            "is_valid": valid,
            "validity": "valid" if valid is True else "invalid" if valid is False else "unknown",
            "validity_status": "valid" if valid is True else "invalid" if valid is False else "unknown",
            "outdated": status == "stale",
            "stale": status == "stale",
            "invalid": status == "stale" or valid is False,
            "confirmable": confirmable,
            "message": message,
            "reasons": reasons,
            "verification_errors": verification_errors,
            "target_checks": target_checks,
            "scan_completeness": current_view["scan_completeness"],
            "current_estimate": {
                "estimated_reclaim_bytes": current_view["estimated_reclaim_bytes"],
                "estimated_reclaim_blocks_512": current_view["estimated_reclaim_blocks_512"],
                "estimate_grounded": current_view["estimate_grounded"],
                "estimate_unavailable_reason": current_view["estimate_unavailable_reason"],
                "unverifiable_allocation_files": current_view["unverifiable_allocation_files"],
                "releasable_file_count": current_view["releasable_file_count"],
                "outside_holders": current_view["outside_holders"],
                "files": current_view["files"],
            },
        }

        with self._lock:
            if invalid:
                if record["status"] != "stale":
                    record["invalidated_at"] = now
                    record["invalidation_reasons"] = reasons
                record["status"] = "stale"
                record["valid"] = False
            elif record["status"] == "stale":
                # An invalidation is final; a later partial view cannot undo it.
                record["valid"] = False
            else:
                # unable_to_confirm / active are re-derived on each check.
                record["status"] = status
                record["valid"] = valid

            record["confirmable"] = confirmable
            record["can_confirm"] = confirmable
            record["all_holders_found"] = bool(scan["complete"])
            record["confirmation_status"] = "confirmed" if confirmable else "incomplete"
            record["checked_at"] = now
            record["message"] = message
            record["latest_recheck"] = {
                key: value for key, value in recheck_report.items() if key != "current_estimate"
            }
            if append_history:
                record["rechecks"].append(recheck_report)
                # Keep the API process bounded if a poller rechecks often.
                if len(record["rechecks"]) > 50:
                    record["rechecks"] = record["rechecks"][-50:]

        response = {
            "id": assessment_id,
            "assessment_id": assessment_id,
            **recheck_report,
            "original_estimate": {
                "estimated_reclaim_bytes": record["estimated_reclaim_bytes"],
                "estimated_reclaim_blocks_512": record["estimated_reclaim_blocks_512"],
                "releasable_file_count": record["releasable_file_count"],
                "files": record["files"],
                "outside_holders": record["outside_holders"],
                "created_at": record["created_at"],
            },
            "assessment": self.present(record),
        }
        if not confirmable:
            response["unable_to_confirm"] = True
        return response

    # ------------------------------------------------------------------
    # Demo support
    # ------------------------------------------------------------------
    def demo_info(self) -> dict[str, Any]:
        mountpoint = os.environ.get("DEMO_MOUNTPOINT", "/var/log/demo")
        log_path = os.environ.get("DEMO_LOG_PATH", os.path.join(mountpoint, "shared-deleted.log"))
        scan = scan_deleted_regular_files(mountpoint, self.proc_root, only_logs=False)
        matches = [
            file_record
            for file_record in scan.get("files", [])
            if os.path.normpath(file_record["display_path"]) == os.path.normpath(log_path)
            or os.path.basename(file_record["display_path"]) == os.path.basename(log_path)
        ]
        holder_pids = sorted({pid for file_record in matches for pid in file_record["holder_pids"]})
        mapping_only_pids = sorted(
            {
                holder["pid"]
                for file_record in matches
                for holder in file_record.get("holders", [])
                if holder.get("has_mapping") and not holder.get("has_open_fd")
            }
        )

        env_pids: list[int] = []
        for env_name in ("DEMO_HOLDER_1_PID", "DEMO_HOLDER_2_PID"):
            raw = os.environ.get(env_name)
            if raw and raw.isdigit():
                pid = int(raw)
                identity = read_pid_identity(pid, self.proc_root, read_boot_id(self.proc_root))
                if not identity.is_terminated:
                    env_pids.append(pid)

        return {
            "demo": True,
            "mountpoint": mountpoint,
            "log_path": log_path,
            "configured_holder_pids_from_environment": env_pids,
            "holder_pids_found_via_proc": holder_pids,
            "holder_pids": holder_pids or env_pids,
            "mapping_only_holder_pids": mapping_only_pids,
            "deleted_files": matches,
            "scan_complete": scan["complete"],
            "scan_errors": scan["errors"],
            "example_request": {
                "mountpoint": mountpoint,
                "restart_pids": holder_pids or env_pids,
            },
            "example_curl": (
                f"curl -sS -X POST http://127.0.0.1:8000/assessments "
                f"-H 'Content-Type: application/json' "
                f"-d '{{\"mountpoint\":\"{mountpoint}\",\"restart_pids\":{holder_pids or env_pids}}}'"
            ),
        }
