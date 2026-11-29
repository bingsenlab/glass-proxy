"""PyInstaller frozen entry script for glass-engine.

Handles `--hook-worker` dispatch immediately without importing mitmproxy.
"""

from __future__ import annotations

import sys

if sys.argv[1:] == ["--hook-worker"]:
    from glass_engine.hook_worker import main as hook_worker_main

    hook_worker_main()
    raise SystemExit(0)

from glass_engine.__main__ import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
