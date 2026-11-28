#!/usr/bin/env python3
"""Create a fixed-size demo log with real allocated disk blocks."""

from __future__ import annotations

import argparse
import os
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--path", required=True)
    parser.add_argument("--size-mb", type=int, default=64)
    args = parser.parse_args()

    target = Path(args.path)
    target.parent.mkdir(parents=True, exist_ok=True)
    size_bytes = max(1, args.size_mb) * 1024 * 1024

    line = (
        b"2026-01-01T00:00:00Z demo shared-deleted-log "
        b"sequence=0000000001 level=INFO message=disk-reclamation-demo\n"
    )
    chunk = (line * ((1024 * 1024 // len(line)) + 1))[: 1024 * 1024]

    with open(target, "wb") as handle:
        written = 0
        # Write a few MiB of visible log data, then allocate the rest.
        for _ in range(min(4, max(1, args.size_mb))):
            handle.write(chunk)
            written += len(chunk)
        handle.flush()
        os.fsync(handle.fileno())
        try:
            os.posix_fallocate(handle.fileno(), 0, size_bytes)
        except OSError:
            # Conservative fallback for filesystems without fallocate support:
            # explicitly write zero blocks rather than creating sparse holes.
            one_mib = b"\0" * (1024 * 1024)
            while handle.tell() < size_bytes:
                remaining = size_bytes - handle.tell()
                handle.write(one_mib[: min(len(one_mib), remaining)])
        handle.flush()
        os.fsync(handle.fileno())
        stat_result = os.fstat(handle.fileno())

    print(
        f"demo log prepared: path={target} logical_size={stat_result.st_size} "
        f"allocated_blocks={stat_result.st_blocks} allocated_bytes={stat_result.st_blocks * 512}"
    )


if __name__ == "__main__":
    main()
