import unittest
from threading import RLock
from unittest.mock import Mock
from lab.portal import create_portal


class PortalTest(unittest.TestCase):
    def test_session_and_documents(self):
        engine = Mock(lock=RLock(), blocks={})
        engine.blocked.return_value = False
        app = create_portal(engine)
        app.config.update(TESTING=True, SERVER_NAME="127.0.0.1:8502")
        client = app.test_client()
        self.assertEqual(client.get("/").status_code, 200)
        with client.session_transaction() as session:
            token = session["token"]
        def post(action, **kw):
            return client.post("/", data=dict(token=token, action=action, **kw))
        self.assertEqual(client.post("/").status_code, 403)
        self.assertEqual(post("read",id=0).status_code, 401)
        self.assertEqual(post("login",user="etudiant",password="Campus20!").status_code, 200)
        self.assertIn(b"Flask",post("search",query="python").data)
        self.assertNotIn(b"Flask",post("search",query="absent").data)
        self.assertEqual(post("read",id=1).status_code, 200)
        denied = post("read",id=5)
        self.assertEqual(denied.status_code, 403)
        self.assertNotIn(b"Document priv",denied.data)
        self.assertNotIn("Campus20!",str(engine.observe.call_args_list))
        engine.blocked.return_value = True
        self.assertEqual(post("search",query="python").status_code, 429)
        self.assertEqual(post("logout").status_code, 200)
        engine.blocked.return_value = False
        self.assertEqual(post("read",id=1).status_code, 401)
