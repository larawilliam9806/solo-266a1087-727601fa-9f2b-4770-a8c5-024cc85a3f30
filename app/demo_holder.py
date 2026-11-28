#!/usr/bin/env python3
"""Long-lived demo process that keeps one deleted log file descriptor open."""

from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path


def write_ready_file(path: str | None, payload: dict) -> None:
    if not path:
        return
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_suffix(target.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    os.replace(temporary, target)


def main() -> None:
    parser = argparse.ArgumentParser(description="Hold a demo log file open")
    parser.add_argument("--path", required=True, help="log file path to open")
    parser.add_argument("--name", default="demo-holder", help="display name")
    parser.add_argument("--ready-file", help="JSON file written after open()")
    parser.add_argument(
        "--heartbeat-seconds",
        type=float,
        default=3600.0,
        help="sleep interval; no append is performed after startup",
    )
    args = parser.parse_args()

    # O_APPEND makes this behave like a conventional log writer.  The entrypoint
    # pre-allocates the file before both processes open it; after the file is
    # unlinked we intentionally do not append, keeping block usage stable.
    fd = os.open(args.path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        os.fsync(fd)
    except OSError:
        pass

    stat_result = os.fstat(fd)
    write_ready_file(
        args.ready_file,
        {
            "name": args.name,
            "pid": os.getpid(),
            "fd": fd,
            "path": args.path,
            "device": stat_result.st_dev,
            "inode": stat_result.st_ino,
            "allocated_blocks_512": stat_result.st_blocks,
            "allocated_bytes": stat_result.st_blocks * 512,
            "started_at": time.time(),
        },
    )

    while True:
        time.sleep(max(1.0, args.heartbeat_seconds))


if __name__ == "__main__":
    main()
