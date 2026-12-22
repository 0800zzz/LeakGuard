import base64
import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from unittest import mock

from src import server
from src.ai_engine import AIDecisionEngine
from src.github_app import GitHubIntegration
from src.live_validator import LiveValidator
from src.scanner import RawScanner, risk_score

# Built in pieces so secret scanners do not flag this file.
TOKEN = "gh" + "p_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dF3hJ5"
AWS_SECRET = "wJalrXUtnFEMIK7MDENGbPxRfiCYzzzzzzKEY12a"


def private_key(kind):
    return f"-----BEGIN {kind}PRIVATE" + f" KEY-----\n{'MIIEow' * 10}\n-----END {kind}PRIVATE" + " KEY-----"


def is_noise(text, path="src/app.py"):
    return AIDecisionEngine._soc_heuristic_analysis(RawScanner.scan_text(text, path)[0])["is_false_positive"]


class Scanner(unittest.TestCase):
    def test_multiline_private_keys(self):
        for kind in ("", "RSA ", "EC ", "OPENSSH "):
            found = RawScanner.scan_text("a\n\n" + private_key(kind) + "\nb", "k")
            self.assertEqual([c["line_number"] for c in found], [3], kind)

    def test_only_the_value_is_the_secret(self):
        found = RawScanner.scan_text(f"aws_secret_access_key = '{AWS_SECRET}'", "x")
        self.assertEqual(found[0]["raw_match"], AWS_SECRET)

    def test_context_never_holds_a_secret(self):
        text = f"A='{TOKEN}'\n{private_key('RSA ')}\naws_secret_access_key={AWS_SECRET}\n"
        found = RawScanner.scan_text(text, "x")
        self.assertEqual(len(found), 3)
        for c in found:
            for secret in (TOKEN, AWS_SECRET, "MIIEow"):
                self.assertNotIn(secret, c["context_snippet"] + c["line_text"])

    def test_risk_score(self):
        self.assertEqual(risk_score({}), 0)
        self.assertGreater(risk_score({"CRITICAL": 1}), risk_score({"HIGH": 9}))


class Triage(unittest.TestCase):
    def test_nearby_words_do_not_hide_a_leak(self):
        self.assertFalse(is_noise(f"# see example.com\nTOKEN='{TOKEN}'"))
        self.assertTrue(is_noise(f"dummy_token='{TOKEN}'"))

    def test_severity_needs_whole_words(self):
        c = RawScanner.scan_text(f"domain='{TOKEN}'", "a.py")[0]
        self.assertEqual(AIDecisionEngine._soc_heuristic_analysis(c)["severity"], "HIGH")

    def test_llm_never_receives_the_secret(self):
        verdict = {"is_false_positive": False, "severity": "HIGH"}
        reply = io.BytesIO(json.dumps({"choices": [{"message": {"content": json.dumps(verdict)}}]}).encode())
        candidate = RawScanner.scan_text(f"TOKEN='{TOKEN}'", "a.py")[0]
        with mock.patch.dict(os.environ, {"GROQ_API_KEY": "k"}), \
                mock.patch("urllib.request.urlopen", return_value=reply) as call:
            self.assertEqual(AIDecisionEngine.evaluate_candidate(candidate), verdict)
        self.assertNotIn(TOKEN, call.call_args[0][0].data.decode())


class PullRequest(unittest.TestCase):
    def scan(self, files, contents, env=None):
        """Run the webhook against a fake GitHub; returns (status payload, comment, report)."""
        posted = {}

        def api(method, endpoint, data=None):
            if method == "POST":
                posted["status" if "/statuses/" in endpoint else "comment"] = data
                return {}
            result = files if "/files" in endpoint else contents
            if isinstance(result, Exception):
                raise result
            return result

        payload = {"action": "opened", "pull_request": {"number": 1, "head": {"sha": "a" * 40}},
                   "repository": {"name": "r", "owner": {"login": "o"}}}
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "x", "GROQ_API_KEY": "", "OLLAMA_MODEL": "", **(env or {})}), \
                contextlib.redirect_stdout(io.StringIO()):
            app = GitHubIntegration()
            app._github_api_request = api
            report = app.handle_webhook("pull_request", payload)
        return posted["status"], posted["comment"]["body"], report

    FILES = [{"filename": "src/app.py", "status": "added"}]

    @staticmethod
    def content(text):
        return {"type": "file", "size": len(text), "encoding": "base64",
                "content": base64.b64encode(text.encode()).decode()}

    def test_clean_and_leaking(self):
        self.assertEqual(self.scan(self.FILES, self.content("x = 1"))[0]["state"], "success")
        status, comment, _ = self.scan(self.FILES, self.content(f"T='{TOKEN}'"))
        self.assertEqual(status["state"], "failure")
        self.assertNotIn(TOKEN, comment)

    def test_unread_files_are_never_green(self):
        too_big = {"type": "file", "size": 2_000_000, "encoding": "none", "content": ""}
        for files, contents in ((RuntimeError("500"), None), (self.FILES, RuntimeError("500")), (self.FILES, too_big)):
            status, comment, _ = self.scan(files, contents)
            self.assertEqual(status["state"], "error")
            self.assertIn("incompleto", comment)
            self.assertNotIn("Sin secretos filtrados", comment)

    def test_live_validation_is_opt_in(self):
        with mock.patch.object(LiveValidator, "validate_secret", return_value={"validation_status": "ACTIVE"}) as v:
            self.scan(self.FILES, self.content(f"T='{TOKEN}'"))
            v.assert_not_called()
            report = self.scan(self.FILES, self.content(f"T='{TOKEN}'"), {"LEAKGUARD_LIVE_VALIDATE": "true"})[2]
        self.assertEqual(report["events"][0]["live_validation"], "ACTIVE")


class Api(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        env = mock.patch.dict(os.environ, {"GROQ_API_KEY": "", "OLLAMA_MODEL": "", "GITHUB_WEBHOOK_SECRET": "",
                                           "LEAKGUARD_SCAN_ROOT": self.root.name})
        env.start()
        quiet = mock.patch.object(server.LeakGuardHandler, "log_message")
        quiet.start()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.LeakGuardHandler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        for cleanup in (self.root.cleanup, env.stop, quiet.stop, self.httpd.server_close, self.httpd.shutdown):
            self.addCleanup(cleanup)

    def post(self, path, body, content_type="application/json"):
        url = f"http://127.0.0.1:{self.httpd.server_port}{path}"
        req = urllib.request.Request(url, data=body.encode(), headers={"Content-Type": content_type})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, r.headers, json.load(r)
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.headers, json.load(e)

    def test_scan_stays_inside_the_root(self):
        code, headers, report = self.post("/api/scan/path", json.dumps({"path": self.root.name}))
        self.assertEqual((code, report["metrics"]["risk_score"]), (200, 0))
        self.assertIsNone(headers["Access-Control-Allow-Origin"])
        for path in ("/etc", self.root.name + "/..", "", 5):
            self.assertEqual(self.post("/api/scan/path", json.dumps({"path": path}))[0], 403, path)
        with mock.patch.dict(os.environ, {"LEAKGUARD_SCAN_ROOT": ""}):
            self.assertEqual(self.post("/api/scan/path", json.dumps({"path": self.root.name}))[0], 403)

    def test_bad_requests(self):
        self.assertEqual(self.post("/api/scan/path", "{")[0], 400)
        self.assertEqual(self.post("/api/scan/trigger", "", "text/plain")[0], 415)

    def test_webhook_needs_a_valid_signature(self):
        self.assertEqual(self.post("/api/github/webhook", "{}")[0], 503)
        with mock.patch.dict(os.environ, {"GITHUB_WEBHOOK_SECRET": "s"}):
            self.assertEqual(self.post("/api/github/webhook", "{}")[0], 401)

    def test_demo_has_leaks_and_noise(self):
        report = self.post("/api/scan/trigger", "{}")[2]
        self.assertGreater(report["metrics"]["active_leaks"], 0)
        self.assertGreater(report["metrics"]["false_positives_filtered"], 0)


if __name__ == "__main__":
    unittest.main()
