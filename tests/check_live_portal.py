"""Local integration check for the two published UIs and the portal event log."""
import http.cookiejar
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

client = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                     urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
url = "http://127.0.0.1:8502/"
assert client.open("http://127.0.0.1:8501/_stcore/health",timeout=5).status == 200
started = time.time()
html = client.open(url,timeout=5).read().decode()
token = re.search(r'name="token" value="([^"]+)"',html)[1]


def post(action, status, **data):
    body = urllib.parse.urlencode(dict(token=token,action=action,**data)).encode()
    try:
        response = client.open(url, body, timeout=5)
    except urllib.error.HTTPError as error:
        response = error
    assert response.code == status, (action,response.code)
    print(action,status)
    return response.read().decode()


assert "Bibliothèque" in post("login",200,user="etudiant",password="Campus20!")
assert "Flask" in post("search",200,query="Python")
assert "Accès refusé" in post("read",403,id=5)
post("logout",200)
for _ in range(30):
    snapshot=json.loads(Path("artifacts/campusdocs/state.json").read_text())
    recent=[e for e in snapshot["events"] if e["ts"] >= started-2]
    if any(e["sensor"]=="suricata" and e["port"]==8767 for e in recent):
        break
    time.sleep(.3)
else:
    raise RuntimeError("No network observation from Suricata")
assert [e["kind"] for e in recent if e["sensor"]=="application"][-4:]==["login","search","document","logout"]
assert snapshot["predictions"][-1]["decision"]=="normal"
print("Live events verified",len(recent))
