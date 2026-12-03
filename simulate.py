import argparse
import json
from cybersentinel.client import run_scenario

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Bounded login simulation on 127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    try:
        print(json.dumps(run_scenario(args.port), indent=2))
    except (OSError, ValueError) as error:
        parser.exit(1, "Simulation failed: {}. Start run.py first.\n".format(error))
