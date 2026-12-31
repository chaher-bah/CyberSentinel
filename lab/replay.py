"""Run the detector offline. No target, network connection or firewall."""
import json
from tempfile import TemporaryDirectory
from .engine import Engine


def analyze(root, records):
    groups = {r["stage"]: [] for r in records}
    with (root/"live_events.jsonl").open(encoding="utf-8") as stream:
        for line in stream:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if event.get("stage") in groups:
                groups[event["stage"]].append(event)
    rows = []
    for record in records:
        events = groups[record["stage"]]
        if not events:
            raise ValueError("Trace manquante pour " + record["stage"])
        with TemporaryDirectory() as folder:
            # Default monitor mode, epoch zero. Preserve the original capture order and timestamps.
            detector = Engine(folder, firewall=False, model_path=root/"model.joblib")
            detector.stage = record["stage"]
            for event in events:
                detector.observe(event)
            threats = sorted({a["threat"] for a in detector.alerts})
            rows.append({"Scénario":record["attack"], "Mode enregistré":record["mode"],
                         "Événements":len(detector.events), "Prédictions":len(detector.predictions),
                         "Détection":", ".join(threats) or "Aucune alerte"})
    return rows
