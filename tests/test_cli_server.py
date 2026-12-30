import http.client
import json
import subprocess
import sys
import threading
import unittest
from http.server import ThreadingHTTPServer

from logsift.cli import DashboardHandler


class CLITests(unittest.TestCase):
    def test_stdin(self):
        proc = subprocess.run([sys.executable, "-m", "logsift", "analyze", "-", "--format", "json"], input="ERROR [test] failure", text=True, capture_output=True)
        self.assertEqual(proc.returncode,0,proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["summary"]["counts"]["ERROR"],1)

    def test_missing_file(self):
        proc = subprocess.run([sys.executable, "-m", "logsift", "analyze", "missing-file.log"], capture_output=True)
        self.assertNotEqual(proc.returncode,0)


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server=ThreadingHTTPServer(("127.0.0.1",0),DashboardHandler)
        cls.port=cls.server.server_address[1]
        cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def request(self, method, path, body=None, headers=None):
        conn=http.client.HTTPConnection("127.0.0.1",self.port,timeout=5)
        try:
            conn.request(method,path,body=body,headers=headers or {})
            response=conn.getresponse()
            return response.status,dict(response.getheaders()),response.read()
        finally:
            conn.close()

    def test_static_headers(self):
        status,headers,body=self.request("GET","/")
        self.assertEqual(status,200)
        self.assertIn(b"LogSift",body)
        self.assertEqual(headers["Cache-Control"],"no-store")
        self.assertIn("script-src 'self'",headers["Content-Security-Policy"])

    def test_analysis(self):
        status,_,body=self.request("POST","/api/analyze","ERROR password=demo",{"Content-Type":"text/plain"})
        self.assertEqual(status,200)
        self.assertNotIn(b"password=demo",body)
        self.assertEqual(json.loads(body)["summary"]["counts"]["ERROR"],1)

    def test_disallow_foreign_origin(self):
        status,_,_=self.request("POST","/api/analyze","INFO hello",{"Content-Type":"text/plain","Origin":"https://example.invalid"})
        self.assertEqual(status,403)

    def test_disallow_foreign_host(self):
        status,_,_=self.request("GET","/",headers={"Host":"example.invalid"})
        self.assertEqual(status,403)

    def test_disallow_wrong_content_type(self):
        status,_,_=self.request("POST","/api/analyze","{}",{"Content-Type":"application/json"})
        self.assertEqual(status,415)


if __name__ == "__main__":
    unittest.main()
