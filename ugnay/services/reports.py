"""Report interval and composition policy separate from report persistence."""

from .recommendations import RecommendationService


class ReportService:
    """Builds a historical report from SQL records and report policy."""

    def __init__(self, store, recommendations=None):
        self.store = store
        self.recommendations = recommendations or RecommendationService()

    def report(self, identifier):
        report = self.store.scan_report(identifier)
        report["recommendations"] = self.recommendations.for_report(report)
        return report
