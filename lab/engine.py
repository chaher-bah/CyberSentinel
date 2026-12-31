"""Event normalization, ML inference, correlation and scoped response."""
import json
import subprocess
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
import joblib
import pandas as pd
from .features import FEATURES, extract, rule_predict

LAB_SOURCES = {"127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5", "127.0.0.6"}


class Engine:
    def __init__(self, output, firewall=True, sources=LAB_SOURCES, model_path=None):
        self.output=Path(output); self.output.mkdir(parents=True,exist_ok=True)
        self.sources=sources
        self.bundle=joblib.load(model_path or self.output/"model.joblib")
        self.lock=threading.RLock(); self.firewall=firewall
        self.events=[]; self.predictions=[]; self.alerts=[]; self.responses=[]
        self.windows=defaultdict(deque); self.blocks={}; self.network_blocks={}; self.mode="monitor"
        self.alert_keys=set(); self.epoch=0; self.stage="ready"; self.sensor_status="starting"
        self.last_sensor_event=None

    def _firewall(self, action, source):
        if source not in LAB_SOURCES: raise ValueError("Out-of-scope source")
        command=["iptables", action, "INPUT"]
        if action=="-I": command += ["1"]
        command += ["-i","lo","-s",source,"-d","127.0.0.1","-p","tcp","--syn","-j","DROP"]
        subprocess.run(command,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5)

    def clear_blocks(self):
        with self.lock:
            for source in list(self.network_blocks):
                if self.firewall: self._firewall("-D",source)
                self.network_blocks.pop(source,None)
            self.blocks.clear()

    def start_stage(self, mode, stage):
        if mode not in ("monitor","protect"): raise ValueError("Invalid mode")
        with self.lock:
            self.clear_blocks(); self.windows.clear(); self.alert_keys.clear()
            self.mode=mode; self.stage=stage; self.epoch=time.time()
            self.save()

    def blocked(self, source):
        with self.lock: return self.mode=="protect" and self.blocks.get(source,0)>time.time()

    def expire(self):
        with self.lock:
            now=time.time()
            for source,expiry in list(self.network_blocks.items()):
                if expiry<=now:
                    if self.firewall: self._firewall("-D",source)
                    self.network_blocks.pop(source,None)
            self.blocks={s:t for s,t in self.blocks.items() if t>now}

    def observe(self, event):
        with self.lock:
            source=event.get("source")
            if source not in self.sources or event["ts"] < self.epoch: return
            event=dict(event,mode=self.mode,stage=self.stage)
            self.events.append(event)
            with (self.output/"live_events.jsonl").open("a") as f: f.write(json.dumps(event)+"\n")
            if event["kind"] not in ("syn","login","search"): self.save(); return
            window=self.windows[source]; window.append(event)
            while window and event["ts"]-window[0]["ts"]>15: window.popleft()
            features=extract(list(window))
            start=time.perf_counter()
            frame=pd.DataFrame([features],columns=FEATURES)
            model=self.bundle["model"]; proba=model.predict_proba(frame)[0]
            best=int(proba.argmax()); prediction=str(model.classes_[best]); confidence=float(proba[best])
            rule=rule_predict(features)
            evidence={"brute_force":features["login_failures"]>=3,
                      "sqli":features["sql_tokens"]>=1 and features["special_characters"]>=2,
                      "port_scan":features["distinct_ports"]>=5}
            decision=prediction if prediction!="normal" and confidence>=.60 and evidence.get(prediction,False) else rule
            # A multiclass model has one label, but an incident may contain several attacks.
            decisions={decision}
            if event["kind"]=="login" and features["login_failures"]>=5:
                decisions.add("brute_force")
            if event["kind"]=="search":
                request_features=extract([event])
                if request_features["sql_tokens"]>=1 and request_features["special_characters"]>=3:
                    decisions.add("sqli")
            # The ML detector scores evidence, never ground-truth scenario labels.
            self.predictions.append(dict(ts=event["ts"],source=source,mode=self.mode,stage=self.stage,
                                         model_prediction=prediction,confidence=confidence,rule=rule,decision=decision,decisions=sorted(decisions-{"normal"}),
                                         inference_ms=1000*(time.perf_counter()-start),features=features))
            for decision in sorted(decisions-{"normal"}):
                key=(source,decision)
                if key not in self.alert_keys:
                    self.alert_keys.add(key)
                    self.alerts.append(dict(ts=time.time(),source=source,mode=self.mode,stage=self.stage,
                                            threat=decision,model_prediction=prediction,confidence=confidence,rule=rule))
                    if self.mode=="protect":
                        expiry=time.time()+30; self.blocks[source]=expiry
                        response=dict(ts=time.time(),source=source,threat=decision,stage=self.stage,
                                      action="application_block",expires=expiry,success=True)
                        if decision=="port_scan" and self.firewall:
                            try:
                                self._firewall("-I",source); self.network_blocks[source]=expiry
                                response["action"]="container_firewall_drop"
                            except (subprocess.SubprocessError,OSError) as e:
                                response.update(action="firewall_error",success=False,error=str(e))
                        self.responses.append(response)
            self.save()

    def snapshot(self):
        with self.lock:
            incidents=[]
            groups=defaultdict(list)
            for a in self.alerts: groups[(a["stage"],a["source"],a["mode"])].append(a)
            for (stage,source,mode), alerts in groups.items():
                evidence=[e for e in self.events if e["stage"]==stage and e["source"]==source and e["mode"]==mode]
                incidents.append(dict(stage=stage,source=source,mode=mode,threats=sorted({a["threat"] for a in alerts}),
                                      sensors=sorted({e.get("sensor","application") for e in evidence}),
                                      first_seen=min(e["ts"] for e in evidence),event_count=len(evidence)))
            return dict(mode=self.mode,stage=self.stage,sensor_status=self.sensor_status,last_sensor_event=self.last_sensor_event,
                        event_count=len(self.events),alert_count=len(self.alerts),model=self.bundle["selected"],
                        blocks=self.blocks,network_blocks=self.network_blocks,incidents=incidents,
                        alerts=self.alerts[-300:],responses=self.responses[-100:],predictions=self.predictions[-300:],events=self.events[-300:])

    def save(self):
        data=self.snapshot(); target=self.output/"state.json"; temp=self.output/"state.tmp"
        temp.write_text(json.dumps(data,indent=2)); temp.replace(target)
