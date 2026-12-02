
from datetime import timedelta


def correlate_alerts(logs, alerts):
    incidents = []

    # Group events by source IP, username and host
    groups = {}

    for event in logs:
        key = (
            event["source_ip"],
            event["username"],
            event["host"]
        )
        groups.setdefault(key, []).append(event)

    for key, events in groups.items():
        events.sort(key=lambda event: event["timestamp"])

        failed_logins = [
            e for e in events
            if e["event_type"] == "login"
            and e["status"] == "failed"
        ]

        successful_logins = [
            e for e in events
            if e["event_type"] == "login"
            and e["status"] == "success"
        ]

        suspicious_powershell = [
            e for e in events
            if e["event_type"] == "powershell"
            and e["status"] == "suspicious"
        ]

        suspicious_network = [
            e for e in events
            if e["event_type"] == "network"
            and e["status"] == "suspicious"
        ]

        # Require at least three failed logins
        if len(failed_logins) < 3:
            continue

        incident_created = False

        for first_failure in failed_logins:
            start = first_failure["timestamp"]
            end = start + timedelta(minutes=10)

            # Find a successful login after the failures
            later_failures = [
                e for e in failed_logins
                if start <= e["timestamp"] <= end
            ]

            later_successes = [
                e for e in successful_logins
                if start <= e["timestamp"] <= end
            ]

            if len(later_failures) < 3 or not later_successes:
                continue

            success_time = later_successes[0]["timestamp"]

            # Include suspicious activity occurring after successful login
            powershell_after_login = [
                e for e in suspicious_powershell
                if success_time <= e["timestamp"] <= success_time + timedelta(minutes=10)
            ]

            network_after_login = [
                e for e in suspicious_network
                if success_time <= e["timestamp"] <= success_time + timedelta(minutes=10)
            ]

            evidence = [
                "Three or more failed login attempts",
                "Successful login after failed attempts"
            ]

            score = 60

            if powershell_after_login:
                evidence.append("Suspicious PowerShell activity after login")
                score += 20

            if network_after_login:
                evidence.append("Suspicious network activity after login")
                score += 10

            score = min(score, 100)

            severity = (
                "Critical" if score >= 90
                else "High" if score >= 70
                else "Medium"
            )

            incidents.append({
                "incident_id": f"INC-{len(incidents) + 1:03d}",
                "source_ip": key[0],
                "username": key[1],
                "host": key[2],
                "risk_score": score,
                "severity": severity,
                "evidence": evidence,
                "status": "Open"
            })

            incident_created = True
            break

    return incidents
