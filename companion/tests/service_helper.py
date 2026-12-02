# SPDX-License-Identifier: MIT
# Copyright (c) 2026 M2MP and contributors
"""Stops services started by service/tools/start-local.sh, whichever runtime it chose."""
import glob
import os
import signal
import subprocess


def stop_services(tmp, *container_names):
    """php runtime: kill the pid in every <tmp>/*/php.pid. Docker runtime: remove the containers."""
    for pid_file in glob.glob(os.path.join(tmp, "*", "php.pid")):
        try:
            with open(pid_file) as f:
                pid = int(f.read().strip())
            # php -S forks workers that keep the port open: stop them first
            subprocess.run(["pkill", "-TERM", "-P", str(pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            os.kill(pid, signal.SIGTERM)
        except (OSError, ValueError):
            pass
    try:
        subprocess.run(["docker", "rm", "-f", *container_names], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        pass   # no Docker installed: only the php runtime was used
