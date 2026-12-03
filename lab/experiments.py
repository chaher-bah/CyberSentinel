"""Live before/after measurements; ground truth belongs here, not in the detector."""
import json
import time
from pathlib import Path
from . import scenarios


def evaluate(runtime,repeats=3):
    if not 1<=repeats<=5:raise ValueError("Use 1-5 repetitions")
    engine=runtime.engine; results=[];run_id=str(int(time.time()*1000))
    for repetition in range(repeats):
        for mode in ("monitor","protect"):
            for name,scenario in [("normal",scenarios.normal),("brute_force",scenarios.brute_force),("sqli",scenarios.sqli),("port_scan",scenarios.port_scan)]:
                stage=f"{run_id}-{mode}-{name}-{repetition+1}"
                engine.start_stage(mode,stage)
                began=time.time();result=scenario();time.sleep(1.2)
                snapshot=engine.snapshot()
                alerts=[a for a in snapshot["alerts"] if a["stage"]==stage]
                relevant=[e for e in engine.events if e["stage"]==stage]
                predictions=[p for p in engine.predictions if p["stage"]==stage]
                result.update(mode=mode,repetition=repetition+1,stage=stage,duration_seconds=time.time()-began,
                              alert_count=len(alerts),alerts=alerts,suricata_events=sum(e["sensor"]=="suricata" for e in relevant),
                              sensor_signatures=sorted({e.get("signature","") for e in relevant if e["sensor"]=="suricata"}),
                              model_predictions=sorted({p["model_prediction"] for p in predictions}),
                              first_detection_seconds=min((a["ts"]-began for a in alerts),default=None),
                              responses=[r for r in snapshot["responses"] if r["stage"]==stage])
                results.append(result)
                (engine.output/"experiment_progress.json").write_text(json.dumps(results,indent=2))
    # One multi-stage incident ties the same source across network and app sensors.
    engine.start_stage("monitor",run_id+"-correlation-chain")
    scenarios.port_scan("127.0.0.6");scenarios.brute_force("127.0.0.6");scenarios.sqli("127.0.0.6")
    time.sleep(1.5)
    engine.start_stage("protect","ready")
    chain=[i for i in engine.snapshot()["incidents"] if i["stage"]==run_id+"-correlation-chain"]
    stats=[]
    with (engine.output/"sensor"/"eve.json").open() as stream:
        for line in stream:
            try:item=json.loads(line)
            except json.JSONDecodeError:continue
            if item.get("event_type")=="stats":stats.append(item["stats"])
    capture=stats[-1].get("capture",{}) if stats else {}
    checks={
        "monitor_attacks_succeed":all(r["success"] for r in results if r["mode"]=="monitor" and r["attack"]!="normal"),
        "protected_attacks_contained":all(not r["success"] for r in results if r["mode"]=="protect" and r["attack"]!="normal"),
        "legitimate_requests_pass":all(r["success"] for r in results if r["attack"]=="normal"),
        "real_suricata_telemetry":all(r["suricata_events"]>0 for r in results),
        "firewall_response_executed":any(x["action"]=="container_firewall_drop" and x["success"] for r in results for x in r["responses"]),
        "no_response_errors":all(x["success"] for r in results for x in r["responses"]),
        "correlated_network_and_application":any(set(i["sensors"])=={"application","suricata"} for i in chain),
        "three_threats_in_correlated_incident":any(set(i["threats"])=={"brute_force","sqli","port_scan"} for i in chain),
        "no_capture_packet_drops":bool(capture) and capture.get("kernel_drops",-1)==0,
    }
    report=dict(run_id=run_id,repetitions=repeats,results=results,checks=checks,passed=all(checks.values()),
                finished_at=time.time(),capture_stats=capture,correlated_incidents=chain,
                sensor="real Suricata on container loopback",scope="fixed local targets and fictional data")
    (engine.output/"experiments.json").write_text(json.dumps(report,indent=2))
    (engine.output/"predictions.jsonl").write_text("".join(json.dumps(p)+"\n" for p in engine.predictions))
    from .reporting import build_reports
    build_reports(engine.output)
    return report
