
from analyzer.log_parser import load_logs

file_path = "data/security_logs.csv"

logs = load_logs(file_path)

if logs is not None:
    print("\n===== SOC ALERT ANALYZER: LOG PARSER TEST =====")

    print("Total security events:", len(logs))

    print("\nSecurity log records:")

    for event in logs:
        print(event)

else:
    print("Log parsing failed.")
