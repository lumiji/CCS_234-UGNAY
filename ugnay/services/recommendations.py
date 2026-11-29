"""Rules for turning saved network measurements into user guidance."""


class RecommendationService:
    """Creates deliberately basic, explainable network-security recommendations."""

    def for_report(self, report):
        recommendations = []
        histories = [device.get("ping_history") or [] for device in report["devices"]]
        latest = [history[0] for history in histories if history]

        if not report["devices"]:
            recommendations.append({"severity": "info", "message": "No devices were found in this scan. Check the network connection and run discovery again."})
        elif not latest:
            recommendations.append({"severity": "info", "message": "No ping tests are available for this scan. Test selected devices to measure latency and packet loss."})
        if any(item.get("packet_loss_percent", 0) > 0 for item in latest):
            recommendations.append({"severity": "warning", "message": "Packet loss was detected. Check the affected device connection and repeat the ping test."})
        if any(item.get("status") == "Unreachable" for item in latest):
            recommendations.append({"severity": "warning", "message": "An unreachable device was detected. Verify power, Wi-Fi signal, cabling, and ICMP access."})
        if any((item.get("average_latency_ms") or 0) >= 100 for item in latest):
            recommendations.append({"severity": "warning", "message": "High latency was detected. Reduce congestion and check wireless signal strength."})
        if latest and not any(item.get("packet_loss_percent", 0) > 0 or item.get("status") == "Unreachable"
                                  or (item.get("average_latency_ms") or 0) >= 50 for item in latest):
            recommendations.append({"severity": "success", "message": "No elevated average latency or packet loss was detected in the latest tests."})
        recommendations.extend((
            {"severity": "info", "category": "security", "message": "Keep your router firewall enabled and install firmware updates promptly."},
            {"severity": "info", "category": "security", "message": "Use unique, strong passwords for router administration and Wi-Fi access."},
        ))
        return recommendations
