import csv
import os
from collections import defaultdict
from datetime import datetime
import requests

# -----------------------------
# CONFIG
# -----------------------------
BRUTE_FORCE_THRESHOLD = 5
TIME_WINDOW_SECONDS = 10

# -----------------------------
# LOAD CSV LOG
# -----------------------------
def load_csv_log(file_path):
    logs = []

    if not os.path.exists(file_path):
        print("File does not exist. Check the path.")
        return logs

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                logs.append(row)
    except Exception as e:
        print("Error reading file:", e)

    return logs

# -----------------------------
# FAILED LOGIN DETECTION
# -----------------------------
def detect_failed_logins(logs):
    return [log for log in logs if log.get("status", "").lower() == "failed"]

# -----------------------------
# GEO-IP LOOKUP
# -----------------------------
def geo_lookup(ip):
    try:
        response = requests.get(f"http://ip-api.com/json/{ip}", timeout=3)
        data = response.json()

        if data["status"] == "success":
            return f"{data['country']} ({data['city']})"
    except:
        pass

    return "Unknown"

# -----------------------------
# BRUTE FORCE (TIME-BASED)
# -----------------------------
def detect_time_based_attacks(logs):
    attacks = defaultdict(list)

    for log in logs:
        ip = log.get("ip")
        time_str = log.get("timestamp")

        try:
            timestamp = datetime.strptime(time_str, "%Y-%m-%d %H:%M:%S")
            attacks[ip].append(timestamp)
        except:
            continue

    suspicious = {}

    for ip, times in attacks.items():
        times.sort()

        for i in range(len(times)):
            window = [
                t for t in times
                if 0 <= (t - times[i]).total_seconds() <= TIME_WINDOW_SECONDS
            ]

            if len(window) >= BRUTE_FORCE_THRESHOLD:
                suspicious[ip] = len(window)
                break

    return suspicious

# -----------------------------
# SEVERITY CLASSIFICATION
# -----------------------------
def classify_severity(attempts):
    if attempts >= 10:
        return "HIGH"
    elif attempts >= 5:
        return "MEDIUM"
    else:
        return "LOW"

# -----------------------------
# MAIN ANALYSIS
# -----------------------------
def analyze_csv(file_path):
    logs = load_csv_log(file_path)

    if not logs:
        return

    print("\n--- Advanced Log Analysis Report ---")

    failed = detect_failed_logins(logs)
    print(f"\nFailed Login Attempts: {len(failed)}")

    # Time-based brute force detection
    attacks = detect_time_based_attacks(failed)

    print("\nDetected Attacks:")
    if attacks:
        for ip, count in attacks.items():
            location = geo_lookup(ip)
            severity = classify_severity(count)

            print(f"[{severity}] {ip} -> {count} attempts | Location: {location}")
    else:
        print("No attacks detected")

    print("\nSample Failed Attempts:")
    for log in failed[:5]:
        print(log)

# -----------------------------
# ENTRY POINT
# -----------------------------
def main():
    print("Advanced Log Analyzer (CSV Mode)")

    file_path = input("Enter CSV log file path: ").strip().strip('"')
    analyze_csv(file_path)


if __name__ == "__main__":
    main()