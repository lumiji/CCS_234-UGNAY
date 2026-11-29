"""Report interval and composition policy separate from report persistence."""

from .recommendations import RecommendationService


class ReportService:
    """Builds a historical report from SQL records and report policy."""

    def __init__(self, store, recommendations=None):
        self.store = store
        self.recommendations = recommendations or RecommendationService()

    def report(self, identifier):
        scan = self.store.scan_record(identifier)
        end = self.store.next_scan_time(identifier)
        saved = scan["snapshot"]
        devices = self.store.devices_for_scan(saved["device_ids"])
        histories = self.store.ping_history_for_interval(scan["scanned_at"], end)
        by_id = {device["id"]: device for device in devices}
        for test in histories:
            if test["device_id"] in by_id:
                by_id[test["device_id"]]["ping_history"].append(test)
        report = {"id": scan["id"], "scanned_at": scan["scanned_at"], "ended_at": end,
                  "network": saved["network"], "devices": devices}
        report["recommendations"] = self.recommendations.for_report(report)
        return report
