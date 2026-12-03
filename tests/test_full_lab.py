import json
import tempfile
import unittest
from pathlib import Path
from lab.features import extract,FEATURES
from lab.training import train,generated_sessions
from lab.engine import Engine
from lab.target import create_target


class FullLabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();cls.directory=Path(cls.temp.name)
        cls.report=train(cls.directory)
    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()

    def test_training_has_disjoint_campaigns_and_heldout_test(self):
        import pandas as pd
        frame=pd.read_csv(self.directory/"dataset.csv")
        groups={s:set(frame.loc[frame.split==s,"campaign"]) for s in ["train","validation","test"]}
        self.assertFalse(groups["train"] & groups["test"])
        self.assertFalse(groups["train"] & groups["validation"])
        self.assertFalse(groups["test"] & groups["validation"])
        self.assertEqual(set(FEATURES),set(self.report["features"]))
        self.assertNotIn("label",FEATURES);self.assertNotIn("campaign",FEATURES)

    def test_feature_extractor_does_not_use_ground_truth_or_ip(self):
        events=[dict(kind="syn",port=8800,ts=1),dict(kind="syn",port=8800,ts=2)]
        expected=extract(events)
        self.assertEqual(expected["distinct_ports"],1)
        self.assertEqual(expected,extract([dict(e,label="sqli",source="anything") for e in events]))

    def test_sql_injection_works_only_in_vulnerable_mode(self):
        engine=Engine(self.directory,firewall=False);client=create_target(engine).test_client()
        source={"REMOTE_ADDR":"127.0.0.4"}
        engine.start_stage("monitor","test-monitor")
        response=client.get("/search",query_string={"q":"' OR 1=1 --"},environ_overrides=source)
        self.assertIn("PRIVATE_LAB_DOCUMENT",response.get_json()["documents"])
        engine.start_stage("protect","test-protect")
        response=client.get("/search",query_string={"q":"' OR 1=1 --"},environ_overrides=source)
        self.assertNotIn("PRIVATE_LAB_DOCUMENT",response.get_json().get("documents",[]))

    def test_parameterized_sql_protects_even_without_detection(self):
        engine=Engine(self.directory,firewall=False);engine.start_stage("protect","secure-sql")
        engine.observe=lambda _:None
        response=create_target(engine).test_client().get("/search",query_string={"q":"' OR 1=1 --"},environ_overrides={"REMOTE_ADDR":"127.0.0.4"})
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.get_json()["documents"],[])

    def test_telemetry_does_not_include_password(self):
        engine=Engine(self.directory,firewall=False)
        create_target(engine).test_client().post("/login",json={"username":"student","password":"private-test"},environ_overrides={"REMOTE_ADDR":"127.0.0.2"})
        self.assertNotIn("private-test",json.dumps(engine.events))

    def test_external_source_rejected_and_forward_header_ignored(self):
        client=create_target(Engine(self.directory,firewall=False)).test_client()
        r=client.get("/search?q=Python",environ_overrides={"REMOTE_ADDR":"192.0.2.1"},headers={"X-Forwarded-For":"127.0.0.3"})
        self.assertEqual(r.status_code,403)

    def test_single_syn_does_not_trigger_response(self):
        import time
        engine=Engine(self.directory,firewall=False);engine.start_stage("protect","normal-syn")
        engine.observe(dict(ts=time.time(),kind="syn",source="127.0.0.3",port=8765,sensor="suricata"))
        self.assertFalse(engine.blocked("127.0.0.3"))

    def test_mixed_incident_keeps_all_three_threats(self):
        import time
        engine=Engine(self.directory,firewall=False);engine.start_stage("monitor","mixed")
        def observe(kind,**fields):
            engine.observe(dict(ts=time.time(),kind=kind,source="127.0.0.6",sensor="suricata" if kind=="syn" else "application",**fields))
        for port in range(8800,8810):observe("syn",port=port)
        for _ in range(6):observe("login",success=False)
        observe("search",query="' OR 1=1 --")
        incident=engine.snapshot()["incidents"][0]
        self.assertEqual(set(incident["threats"]),{"port_scan","brute_force","sqli"})
        self.assertEqual(set(incident["sensors"]),{"application","suricata"})


if __name__=="__main__":unittest.main()
