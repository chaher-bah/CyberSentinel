"""CLI for the already running lab; never starts a second sensor."""
import argparse
import http.client
import json
import time


def call(path,body=None):
    c=http.client.HTTPConnection("127.0.0.1",8766,timeout=5)
    c.request("POST" if body is not None else "GET",path,json.dumps(body) if body is not None else None,{"Content-Type":"application/json"})
    r=c.getresponse();data=json.loads(r.read());c.close()
    return r.status,data


if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("command",choices=["status","evaluate","wait"]);p.add_argument("--repeats",type=int,default=3);a=p.parse_args()
    if a.command=="evaluate":
        code,data=call("/evaluate",{"repeats":a.repeats});print(json.dumps(data,indent=2))
        if code!=202:raise SystemExit(1)
    elif a.command=="status":print(json.dumps(call("/status")[1],indent=2))
    else:
        deadline=time.monotonic()+600
        while time.monotonic()<deadline:
            data=call("/status")[1]
            if not data.get("running"):
                print(json.dumps(data,indent=2));raise SystemExit(0 if data.get("passed") else 1)
            time.sleep(2)
        raise SystemExit("Evaluation timeout")
