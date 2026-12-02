
from analyzer.log_parser import load_logs
from analyzer.alert_detector import detect_alerts

logs = load_logs("data/security_logs.csv")

if logs is not None:
    alerts = detect_alerts(logs)

    print("\n===== SOC ALERT DETECTION RESULTS =====")
    print("Total alerts detected:", len(alerts))

    for alert in alerts:
        print("\nAlert Type:", alert["alert_type"])
        print("Severity:", alert["severity"])
        print("Source IP:", alert["source_ip"])
        print("MITRE Technique:", alert["mitre_technique"])
        print("Description:", alert["description"])
