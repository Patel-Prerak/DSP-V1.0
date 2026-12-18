"""
Device Surveillance Platform (DSP) — Cross-Platform Launcher
"""

import argparse
import os
import threading
import time
import webbrowser
import uvicorn


def main():
    parser = argparse.ArgumentParser(description="Device Surveillance Platform (DSP)")
    parser.add_argument("--host", default=os.getenv("HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.getenv("PORT", "8000")))
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()

    print("=" * 68)
    print("  DEVICE SURVEILLANCE PLATFORM (DSP) — AI IoT & Malware Defense")
    print("=" * 68)
    print(f"  [*] Web Dashboard (Local):  http://127.0.0.1:{args.port}")
    print(f"  [*] REST API Docs (Swagger): http://127.0.0.1:{args.port}/docs")
    print("=" * 68)

    if not args.no_browser:
        def _open():
            time.sleep(1.5)
            webbrowser.open(f"http://127.0.0.1:{args.port}")
        threading.Thread(target=_open, daemon=True).start()

    uvicorn.run("backend.main:app", host=args.host, port=args.port, reload=False)


if __name__ == "__main__":
    main()
