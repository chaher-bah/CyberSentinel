import argparse
import json
from cybersentinel.client import request_json

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Read local security events and counters")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--events", action="store_true")
    args = parser.parse_args()
    try:
        _, data = request_json(args.port, "/api/events" if args.events else "/api/status")
        print(json.dumps(data, indent=2))
    except (OSError, ValueError) as error:
        parser.exit(1, "Cannot read laboratory: {}\n".format(error))
