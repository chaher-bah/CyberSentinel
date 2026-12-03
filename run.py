"""Run the local target. Example: python run.py --mode protect."""
import argparse
from pathlib import Path
from cybersentinel.app import create_app

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CyberSentinel local laboratory")
    parser.add_argument("--mode", choices=["monitor", "protect"], default="protect")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--db", type=Path, default=None)
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("Choose a port between 1024 and 65535.")
    create_app(args.db, args.mode).run(host="127.0.0.1", port=args.port, debug=False, use_reloader=False)
