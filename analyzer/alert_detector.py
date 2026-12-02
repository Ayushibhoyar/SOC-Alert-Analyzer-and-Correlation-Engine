
from datetime import timedelta


def detect_alerts(logs):
    alerts = []

    # Rule 1: Detect multiple failed login attempts
    failed_logins = {}

    for event in logs:
        if event["event_type"] == "login" and event["status"] == "failed":
            key = (
                event["source_ip"],
                event["username"],
                event["host"]
            )
            failed_logins.setdefault(key, []).append(event)

    for key, events in failed_logins.items():
        events.sort(key=lambda event: event["timestamp"])

        for event in events:
            end_time = event["timestamp"] + timedelta(minutes=10)

            matching = [
                item for item in events
                if event["timestamp"] <= item["timestamp"] <= end_time
            ]

            if len(matching) >= 3:
                alerts.append({
                    "alert_type": "Multiple Failed Logins",
                    "source_ip": key[0],
                    "username": key[1],
                    "host": key[2],
                    "severity": "High",
                    "mitre_technique": "T1110",
                    "description": "Three or more failed logins within 10 minutes",
                    "timestamp": event["timestamp"]
                })
                break

    # Rule 2: Suspicious PowerShell activity
    for event in logs:
        if event["event_type"] == "powershell" and event["status"] == "suspicious":
            alerts.append({
                "alert_type": "Suspicious PowerShell Activity",
                "source_ip": event["source_ip"],
                "username": event["username"],
                "host": event["host"],
                "severity": "High",
                "mitre_technique": "T1059.001",
                "description": event["details"],
                "timestamp": event["timestamp"]
            })

    # Rule 3: Suspicious network activity
    for event in logs:
        if event["event_type"] == "network" and event["status"] == "suspicious":
            alerts.append({
                "alert_type": "Suspicious Network Activity",
                "source_ip": event["source_ip"],
                "username": event["username"],
                "host": event["host"],
                "severity": "Medium",
                "mitre_technique": "Needs investigation",
                "description": event["details"],
                "timestamp": event["timestamp"]
            })

    return alerts
