#!/usr/bin/env python3
#
# Copyright © 2026 The Cloud Hypervisor Authors. All rights reserved.
#
# SPDX-License-Identifier: Apache-2.0

import subprocess
import sys
from html import escape
from pathlib import Path


def coverage_rows(report, tracked):
    rows = []
    source = None
    for line in report:
        line = line.rstrip("\n")
        if line.startswith("SF:"):
            source = line[3:]
            covered = total = 0
        elif source in tracked:
            if line.startswith("LH:"):
                covered = int(line[3:])
            elif line.startswith("LF:"):
                total = int(line[3:])
            elif line == "end_of_record":
                rows.append((source, covered, total))
                source = None
    return sorted(rows, key=lambda row: row[0])


def print_row(name, covered, total):
    percentage = f"{covered / total:.2%}" if total else "N/A"
    print(f"| {name} | {covered} | {total} | {percentage} |")


def main():
    tracked = set(subprocess.check_output(["git", "ls-files", "-z"], text=True).split("\0"))
    tracked.discard("")
    with Path(sys.argv[1]).open(encoding="utf-8") as report:
        rows = coverage_rows(report, tracked)

    print("## GNU unit test line coverage\n")
    if not rows:
        print("No coverage data for tracked files in the LCOV report.")
        return

    print("| File | Covered lines | Total lines | Coverage |")
    print("| --- | ---: | ---: | ---: |")
    for source, covered, total in rows:
        print_row(escape(source, quote=False).replace("|", "&#124;"), covered, total)
    print_row("**Total**", sum(row[1] for row in rows), sum(row[2] for row in rows))


if __name__ == "__main__":
    main()