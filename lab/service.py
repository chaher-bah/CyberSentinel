import json
import asyncio
from .portal import create_portal, SOURCE
from .engine import Engine
from .proxy import serve
import logging
import signal
import subprocess
import threading
import time
from flask import Flask,jsonify,request
from werkzeug.serving import make_server
from .training import ART,train
from .runtime import Runtime
from .experiments import evaluate


def main():
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    ART.mkdir(exist_ok=True)
    train(ART)
    portal=Engine(ART/"campusdocs",firewall=False,sources={SOURCE},model_path=ART/"model.joblib")
    runtime=Runtime(ART)
    runtime.sensor.portal=portal
    runtime.start()
    portal.sensor_status=runtime.engine.sensor_status
    portal.start_stage("protect","campusdocs")
    web=make_server("127.0.0.1",8767,create_portal(portal),threaded=True)
    threading.Thread(target=web.serve_forever,daemon=True).start()
    relay=threading.Thread(target=asyncio.run,args=(serve(8502,portal=True),),daemon=True)
    relay.start()
    lock=threading.Lock();stop=threading.Event()
    status={"running":False,"message":"Prêt"};status_lock=threading.Lock()
    def save_status():
        temp=ART/"run_status.tmp";temp.write_text(json.dumps(status));temp.replace(ART/"run_status.json")
    def worker(repeats):
        try:
            result=evaluate(runtime,repeats)
            with status_lock:status.update(running=False,message="Évaluation terminée",passed=result["passed"],finished_at=time.time());save_status()
        except Exception as e:
            logging.exception("Evaluation failed")
            with status_lock:status.update(running=False,message="Échec de l'évaluation",error=str(e));save_status()
        finally:lock.release()
    def launch(repeats):
        if not lock.acquire(blocking=False):return False
        with status_lock:
            status.clear();status.update(running=True,message="Évaluation des scénarios en cours",started_at=time.time());save_status()
        threading.Thread(target=worker,args=(repeats,),daemon=True).start();return True
    app=Flask("controller")
    @app.get("/status")
    def get_status():return jsonify(status)
    @app.post("/evaluate")
    def run_evaluation():
        if request.remote_addr!="127.0.0.1":return jsonify(error="Local only"),403
        data=request.get_json(silent=True) or {};repeats=data.get("repeats",3)
        if type(repeats) is not int or not 1<=repeats<=5:return jsonify(error="1-5 repetitions"),400
        if not launch(repeats):return jsonify(error="An experiment is already running"),409
        return jsonify(started=True),202
    controller=make_server("127.0.0.1",8766,app,threaded=True)
    threading.Thread(target=controller.serve_forever,daemon=True).start()
    dashboard=subprocess.Popen(["streamlit","run","dashboard.py","--server.address=0.0.0.0","--server.port=8501","--server.headless=true","--browser.gatherUsageStats=false"])
    def end(*_):stop.set()
    signal.signal(signal.SIGTERM,end);signal.signal(signal.SIGINT,end)
    save_status()
    try:
        while not stop.wait(1):
            if not relay.is_alive():raise RuntimeError("CampusDocs relay stopped")
            if dashboard.poll() is not None:raise RuntimeError("Dashboard stopped")
            if runtime.sensor.process.poll() is not None:raise RuntimeError("Suricata stopped")
    finally:
        web.shutdown();web.server_close()
        controller.shutdown();controller.server_close();dashboard.terminate()
        try:dashboard.wait(timeout=5)
        except subprocess.TimeoutExpired:dashboard.kill()
        runtime.close()


if __name__=="__main__":main()
