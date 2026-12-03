"""Repeat the same HTTP scenario in isolated monitor and protect laboratories."""
import json
import logging
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from werkzeug.serving import make_server
from cybersentinel.app import create_app
from cybersentinel.client import request_json, run_scenario


def compare():
    report = {}
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    with TemporaryDirectory(prefix="cybersentinel-") as temp:
        for mode in ("monitor", "protect"):
            app = create_app(Path(temp) / (mode + ".sqlite3"), mode)
            server = make_server("127.0.0.1", 0, app)
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                steps = run_scenario(server.server_port)
                _, status = request_json(server.server_port, "/api/status")
                report[mode] = dict(steps=steps, counts=status["counts"])
            finally:
                server.shutdown()
                thread.join(timeout=5)
                server.server_close()
    expected = {"monitor": [200] + [401]*6 + [200], "protect": [200] + [401]*5 + [429, 429]}
    for mode, codes in expected.items():
        observed = [step["http_status"] for step in report[mode]["steps"]]
        if observed != codes:
            raise RuntimeError("Unexpected {} sequence: {}".format(mode, observed))
    return report


if __name__ == "__main__":
    report = compare()
    output = Path(__file__).resolve().parent / "reports" / "baseline_comparison.json"
    output.parent.mkdir(exist_ok=True)
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    print("\nPASS: monitor allows the final valid login; protect blocks it.")
    print("Report:", output)
