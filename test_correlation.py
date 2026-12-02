
from analyzer.log_parser import load_logs
from analyzer.alert_detector import detect_alerts
from analyzer.correlation_engine import correlate_alerts

logs = load_logs("data/security_logs.csv")

if logs is not None:
    alerts = detect_alerts(logs)
    incidents = correlate_alerts(logs, alerts)

    print("\n===== SOC INCIDENT CORRELATION RESULTS =====")
    print("Total alerts:", len(alerts))
    print("Total incidents:", len(incidents))

    for incident in incidents:
        print("\nIncident ID:", incident["incident_id"])
        print("Source IP:", incident["source_ip"])
        print("Username:", incident["username"])
        print("Host:", incident["host"])
        print("Risk Score:", incident["risk_score"])
        print("Severity:", incident["severity"])
        print("Status:", incident["status"])

        print("Evidence:")
        for item in incident["evidence"]:
            print("-", item)
