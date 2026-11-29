"""Unit tests. Run from the project folder:  python -m unittest discover -s tests -v

The live tests start their own small servers on free local ports, so they work
even when local_test_services.py is not running.
"""
import os
import socket
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import exposure_checker as ec


class QuietHandler(BaseHTTPRequestHandler):
    """A tiny web server that answers every GET with 'hello'."""
    def do_GET(self):
        body = b"hello"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


def free_port():
    """Ask the computer for a port nobody is using."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class TestTargetCheck(unittest.TestCase):
    def test_local_address_allowed(self):
        self.assertTrue(ec.check_target_allowed("127.0.0.1")[0])

    def test_public_address_rejected(self):
        self.assertFalse(ec.check_target_allowed("8.8.8.8")[0])

    def test_private_address_rejected(self):
        self.assertFalse(ec.check_target_allowed("192.168.1.1")[0])

    def test_hostname_rejected(self):
        self.assertFalse(ec.check_target_allowed("example.com")[0])


class TestLoadPorts(unittest.TestCase):
    def test_bad_ports_are_reported_not_fatal(self):
        temp = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
        temp.write("80\nabc\n70000\n0\n# comment\n\n80\n443\n")
        temp.close()
        self.addCleanup(os.remove, temp.name)

        ports, problems = ec.load_ports(temp.name)
        self.assertEqual(ports, [80, 443])
        self.assertEqual(len(problems), 4)    # abc, 70000, 0, duplicate 80

    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            ec.load_ports("this_file_does_not_exist.txt")


class TestLiveScan(unittest.TestCase):
    def test_http_port_open_and_other_port_closed(self):
        port = free_port()
        server = HTTPServer(("127.0.0.1", port), QuietHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        open_result = ec.scan_port("127.0.0.1", port)
        closed_result = ec.scan_port("127.0.0.1", free_port())

        self.assertEqual(open_result["state"], "OPEN")
        self.assertEqual(open_result["service"], "http")
        self.assertTrue(open_result["http_status"].startswith("200"))
        self.assertEqual(open_result["content_type"], "text/plain")
        self.assertEqual(closed_result["state"], "CLOSED")
        self.assertEqual(closed_result["risk"], "INFO")

    def test_banner_is_read(self):
        port = free_port()
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", port))
        listener.listen(5)
        self.addCleanup(listener.close)

        def serve():
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                conn.sendall(b"TEST BANNER 1.0\r\n")
                conn.close()

        threading.Thread(target=serve, daemon=True).start()
        self.assertEqual(ec.get_banner("127.0.0.1", port), "TEST BANNER 1.0")


class TestCounting(unittest.TestCase):
    def test_counts(self):
        results = [{"state": "OPEN", "risk": "MEDIUM"},
                   {"state": "CLOSED", "risk": "INFO"}]
        counts = ec.count_results(results)
        self.assertEqual(counts["OPEN"], 1)
        self.assertEqual(counts["CLOSED"], 1)
        self.assertEqual(counts["highest_risk"], "MEDIUM")

    def test_risk_levels(self):
        self.assertEqual(ec.rate_risk(5000, "CLOSED", "")[0], "INFO")
        self.assertEqual(ec.rate_risk(5000, "OPEN", "http")[0], "MEDIUM")
        self.assertEqual(ec.rate_risk(5000, "OPEN", "banner")[0], "LOW")
        self.assertEqual(ec.rate_risk(23, "OPEN", "banner")[0], "HIGH")


if __name__ == "__main__":
    unittest.main()
