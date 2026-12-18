"""CLI entrypoint for `python -m council.benchmarks`."""

from __future__ import annotations

import os
import sys

from .run_benchmark import main

if __name__ == "__main__":
    argv = list(sys.argv[1:])
    if not argv and not os.environ.get("COUNCIL_BENCHMARK_LIVE"):
        argv = ["--offline"]
    raise SystemExit(main(argv))
