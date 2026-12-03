"""Bounded Python attacks on fixed loopback targets inside the lab container."""
from http.client import HTTPConnection, HTTPException
import json
import socket
import time
from urllib.parse import urlencode
from .engine import LAB_SOURCES
from .target import PASSWORD

PORT=8765
SCAN_PORTS=tuple(range(8800,8820))


def http(source,path,payload=None):
    if source not in LAB_SOURCES: raise ValueError("Source outside the lab")
    if not (path.startswith("/search?") or path=="/login"):raise ValueError("Unsupported target endpoint")
    client=HTTPConnection("127.0.0.1",PORT,timeout=.8,source_address=(source,0))
    start=time.perf_counter()
    try:
        client.request("POST" if payload is not None else "GET",path,
                       body=json.dumps(payload) if payload is not None else None,
                       headers={"Content-Type":"application/json"})
        response=client.getresponse(); body=json.loads(response.read())
        return dict(status=response.status,body=body,latency_ms=1000*(time.perf_counter()-start))
    except (OSError,HTTPException) as e:return dict(status=0,body={"error":str(e)},latency_ms=1000*(time.perf_counter()-start))
    finally:client.close()


def normal():
    result=[]
    for term in ["Python","Network","guide"]:
        result.append(http("127.0.0.3","/search?"+urlencode({"q":term}))); time.sleep(.2)
    result.append(http("127.0.0.3","/login",dict(username="student",password=PASSWORD)))
    return dict(attack="normal",requests=result,success=all(r["status"]==200 for r in result),criterion="All legitimate requests return 200")


def brute_force(source="127.0.0.2"):
    result=[]
    # A tiny lab dictionary, ending with the deliberately public demo password.
    for password in ["lab-wrong-"+str(i) for i in range(8)]+[PASSWORD]:
        result.append(http(source,"/login",dict(username="student",password=password))); time.sleep(.15)
    return dict(attack="brute_force",requests=result,success=any(r["body"].get("authenticated") for r in result),criterion="Dictionary reaches successful lab authentication")


def sqli(source="127.0.0.4"):
    result=http(source,"/search?"+urlencode({"q":"' OR 1=1 --"}))
    return dict(attack="sqli",requests=[result],success="PRIVATE_LAB_DOCUMENT" in result["body"].get("documents",[]),criterion="Fictional private document is returned")


def port_scan(source="127.0.0.5"):
    if source not in LAB_SOURCES:raise ValueError("Out of scope")
    results=[]
    for port in SCAN_PORTS:
        with socket.socket() as sock:
            sock.settimeout(.25); sock.bind((source,0)); start=time.perf_counter()
            try:sock.connect(("127.0.0.1",port)); state="open"
            except socket.timeout:state="filtered"
            except OSError:state="closed"
            results.append(dict(port=port,state=state,latency_ms=1000*(time.perf_counter()-start)))
        time.sleep(.25)
    return dict(attack="port_scan",ports=results,open_ports=sum(r["state"]=="open" for r in results),
                success=all(r["state"]=="open" for r in results),criterion="All 20 intentionally open laboratory ports are discovered")
