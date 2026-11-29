from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from ugnay.models import Device, DeviceStatus, NetworkInfo, PingReply, PingResult
from ugnay.reporting import ReportingService, get_report_recommendations


class ReportingServiceTests(unittest.TestCase):
    def setUp(self):
        self.service = ReportingService()
        self.network = NetworkInfo("192.168.1.10", "192.168.1.0/24")
        self.at = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)

    def result(self, status, replies, average=None, maximum=None, loss=0):
        return PingResult("192.168.1.24", self.at, tuple(replies), average, maximum, loss, status)

    def test_report_contains_required_summary_and_dynamic_recommendations(self):
        failed = self.result(DeviceStatus.UNREACHABLE, [PingReply(1, None)] * 4, loss=100)
        report = self.service.generate_report(
            self.network, (Device("192.168.1.24", "Office laptop", result=failed),), self.at
        )
        self.assertIn("Generated:", report.text)
        self.assertIn("Devices detected: 1", report.text)
        self.assertIn("PING RESULTS", report.text)
        self.assertIn("NETWORK PERFORMANCE SUMMARY", report.text)
        self.assertIn("Unreachable host", report.text)
        self.assertIn("Firewall protection", report.text)
        self.assertIn("Password security", report.text)
        self.assertEqual(report.health, "Attention needed")

    def test_recommendations_use_latest_web_result_only(self):
        records = [{"name": "Router", "ip_address": "192.168.1.1", "ping_history": [
            {"status": "Responding", "packet_loss_percent": 0, "average_latency_ms": 8},
            {"status": "Unreachable", "packet_loss_percent": 100, "average_latency_ms": None},
        ]}]
        titles = [item.title for item in get_report_recommendations(records)]
        self.assertIn("Connectivity looks stable", titles)
        self.assertNotIn("Unreachable host", titles)

    def test_export_writes_utf8_text(self):
        report = self.service.generate_report(self.network, (), self.at)
        with TemporaryDirectory() as directory:
            destination = Path(directory) / "report.txt"
            self.service.export_report(report, destination)
            self.assertIn("NETWORK HEALTH REPORT", destination.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
