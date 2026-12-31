"""Real Suricata process and EVE JSON ingestion. No fabricated sensor events."""
import datetime
import json
import signal
import subprocess
import threading
import time
from pathlib import Path


class Sensor:
    portal = None
    def __init__(self,engine):
        self.engine=engine; self.stop_event=threading.Event(); self.thread=None; self.process=None
        self.directory=engine.output/"sensor"; self.directory.mkdir(exist_ok=True)
        self.log=None; self.seen=set(); self.ready=threading.Event();self.capture=None;self.capture_log=None

    def start(self):
        # This directory is for the current service run; archive the previous EVE file.
        eve=self.directory/"eve.json"
        if eve.exists(): eve.replace(self.directory/("eve-"+str(int(time.time()))+".json"))
        self.log=(self.directory/"suricata.log").open("w")
        self.capture_log=(self.directory/"tcpdump.log").open("w")
        capture_path=self.directory/"lab.pcap"
        if capture_path.exists() and capture_path.stat().st_size>24:
            capture_path.replace(self.directory/f"lab-{time.time_ns()}.pcap")
        self.capture=subprocess.Popen(["tcpdump","-i","lo","-nn","-s","0","-U","-w",str(capture_path),
                                       "tcp and (port 8765 or portrange 8800-8819)"],stdout=self.capture_log,stderr=subprocess.STDOUT)
        self.process=subprocess.Popen(["suricata","-c","/app/suricata/lab.yaml","-i","lo","-k","none","--runmode","workers","-l",str(self.directory)],stdout=self.log,stderr=subprocess.STDOUT)
        deadline=time.time()+20
        while time.time()<deadline:
            if self.process.poll() is not None: raise RuntimeError("Suricata exited. Read artifacts/sensor/suricata.log")
            if eve.exists() and "engine started" in (self.directory/"suricata.log").read_text(errors="replace").lower(): break
            time.sleep(.2)
        else: raise RuntimeError("Suricata did not become ready")
        self.engine.sensor_status="running"
        self.thread=threading.Thread(target=self.follow,daemon=True); self.thread.start()
        self.ready.wait(3)

    def follow(self):
        with (self.directory/"eve.json").open() as stream:
            self.ready.set()
            while not self.stop_event.is_set():
                line=stream.readline()
                if not line:
                    if self.process.poll() is not None:
                        self.engine.sensor_status="failed"; self.engine.save(); return
                    time.sleep(.05); continue
                try: event=json.loads(line)
                except json.JSONDecodeError: continue
                if event.get("event_type")!="alert": continue
                source=event.get("src_ip"); sid=event["alert"]["signature_id"]
                ts=datetime.datetime.fromisoformat(event["timestamp"]).timestamp()
                key=(sid,event.get("flow_id"),event["timestamp"])
                if key in self.seen: continue
                self.seen.add(key)
                engine=self.portal if self.portal and source in self.portal.sources else self.engine
                engine.last_sensor_event=time.time()
                engine.observe(dict(ts=ts,source=source,sensor="suricata",kind="syn" if sid==1000001 else "sensor_alert",
                                         port=event.get("dest_port",0),signature=event["alert"]["signature"],sid=sid,
                                         flow_id=event.get("flow_id")))

    def close(self):
        if self.process and self.process.poll() is None:
            self.process.send_signal(signal.SIGINT)
            try:self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:self.process.kill(); self.process.wait()
        self.stop_event.set()
        if self.thread:self.thread.join(timeout=3)
        if self.log:self.log.close()
        if self.capture and self.capture.poll() is None:
            self.capture.send_signal(signal.SIGINT)
            try:self.capture.wait(timeout=5)
            except subprocess.TimeoutExpired:self.capture.kill();self.capture.wait()
        if self.capture_log:self.capture_log.close()
