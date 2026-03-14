#!/usr/bin/env python3
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path
from urllib.request import urlretrieve


APP_DIR = Path(__file__).resolve().parent
CLOUDFLARED_BIN = Path.home() / "cloudflared.bin"
CLOUDFLARED_URL = (
    "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64"
)
PORT = 4000


def ensure_cloudflared():
    if CLOUDFLARED_BIN.exists():
        return

    print("[deploy] downloading cloudflared...")
    urlretrieve(CLOUDFLARED_URL, CLOUDFLARED_BIN)
    CLOUDFLARED_BIN.chmod(0o755)


def wait_for_local_server(max_wait=30):
    import urllib.request

    start = time.time()
    while time.time() - start <= max_wait:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/api/health", timeout=2) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(1)
    return False


def main():
    ensure_cloudflared()

    print("[deploy] starting app server...")
    server_proc = subprocess.Popen(
        ["npm", "start"],
        cwd=APP_DIR,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1
    )

    if not wait_for_local_server():
        print("[deploy] app did not become ready on http://127.0.0.1:4000")
        server_proc.terminate()
        sys.exit(1)

    print("[deploy] starting cloudflare tunnel...")
    tunnel_proc = subprocess.Popen(
        [
            str(CLOUDFLARED_BIN),
            "tunnel",
            "--url",
            f"http://127.0.0.1:{PORT}",
            "--no-autoupdate"
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1
    )

    share_url = None
    url_re = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com")
    start = time.time()

    while time.time() - start <= 40:
        line = tunnel_proc.stdout.readline()
        if not line:
            if tunnel_proc.poll() is not None:
                break
            time.sleep(0.1)
            continue

        match = url_re.search(line)
        if match:
            share_url = match.group(0)
            break

    if not share_url:
        print("[deploy] could not get tunnel URL.")
        tunnel_proc.terminate()
        server_proc.terminate()
        sys.exit(1)

    print("")
    print("======================================")
    print(f"Share this URL: {share_url}")
    print("Keep this terminal open to stay online.")
    print("Press Ctrl+C to stop.")
    print("======================================")
    print("")

    def cleanup(_signum, _frame):
        for proc in (tunnel_proc, server_proc):
            if proc.poll() is None:
                proc.terminate()
        print("\n[deploy] stopped.")
        sys.exit(0)

    signal.signal(signal.SIGINT, cleanup)
    signal.signal(signal.SIGTERM, cleanup)

    while True:
        if server_proc.poll() is not None:
            print("[deploy] app server stopped unexpectedly.")
            cleanup(None, None)
        if tunnel_proc.poll() is not None:
            print("[deploy] tunnel stopped unexpectedly.")
            cleanup(None, None)
        time.sleep(1)


if __name__ == "__main__":
    main()
