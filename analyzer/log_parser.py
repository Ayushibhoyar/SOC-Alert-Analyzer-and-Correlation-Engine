
import csv
from datetime import datetime

REQUIRED_COLUMNS = [
    "timestamp",
    "source_ip",
    "username",
    "host",
    "event_type",
    "status",
    "details"
]


def load_logs(file_path):
    """Read and validate security logs from a CSV file."""

    try:
        with open(file_path, "r", newline="", encoding="utf-8") as file:
            reader = csv.DictReader(file)

            if not reader.fieldnames:
                raise ValueError("CSV file is empty or has no header.")

            missing_columns = [
                column for column in REQUIRED_COLUMNS
                if column not in reader.fieldnames
            ]

            if missing_columns:
                raise ValueError(
                    f"Missing required columns: {missing_columns}"
                )

            logs = []

            for row in reader:
                try:
                    row["timestamp"] = datetime.strptime(
                        row["timestamp"],
                        "%Y-%m-%d %H:%M:%S"
                    )
                    logs.append(row)

                except ValueError:
                    print("Skipping invalid timestamp:", row["timestamp"])

            logs.sort(key=lambda event: event["timestamp"])

            return logs

    except FileNotFoundError:
        print(f"Error: File not found: {file_path}")
        return None

    except Exception as error:
        print(f"Error loading logs: {error}")
        return None
