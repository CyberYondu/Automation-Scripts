import platform
import socket
import psutil
import json
import requests
from datetime import datetime


SUSPICIOUS_KEYWORDS = [
    "mimikatz",
    "meterpreter",
    "keylogger",
    "netcat",
    "ncat",
    "hydra",
    "aircrack",
    "malware",
    "rat"
]


def consent_prompt():
    print("\n")
    print("=====================================================")
    print(" ** ** ** ** * SYSTEM DIAGNOSTIC TOOL * ** ** ** **")
    print("=====================================================")
    print("\n")
    print("This tool collects system diagnostics for security monitoring.")
    print("Data collected:")
    print("- System information")
    print("- CPU / Memory statistics")
    print("- Running processes")
    print("- Network information")
    print("\n===============**********************===============")
    print("\n")

    consent = input("Do you consent to run this diagnostic? (yes/no): ")

    return consent.lower() == "yes"


def collect_system_info():

    info = {}

    info["system"] = {
        "os": platform.system(),
        "hostname": platform.node(),
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "processor": platform.processor()
    }

    hostname = socket.gethostname()
    ip = socket.gethostbyname(hostname)

    info["network"] = {
        "hostname": hostname,
        "ip_address": ip
    }

    info["cpu"] = {
        "cores": psutil.cpu_count(),
        "usage_percent": psutil.cpu_percent(interval=1)
    }

    memory = psutil.virtual_memory()

    info["memory"] = {
        "total": memory.total,
        "used": memory.used,
        "usage_percent": memory.percent
    }

    info["timestamp"] = str(datetime.now())

    return info


def enumerate_processes():

    processes = []

    for proc in psutil.process_iter(['pid', 'name', 'username']):
        try:
            processes.append(proc.info)
        except:
            pass

    return processes


def detect_suspicious(processes):

    suspicious = []

    for proc in processes:

        name = proc.get("name")

        if name:
            for keyword in SUSPICIOUS_KEYWORDS:
                if keyword.lower() in name.lower():
                    suspicious.append(proc)

    return suspicious


def generate_report():

    report = {}

    report["system"] = collect_system_info()

    processes = enumerate_processes()

    report["processes"] = processes

    report["suspicious_processes"] = detect_suspicious(processes)

    return report


def save_report(report):

    filename = "system_diagnostic_report.json"

    with open(filename, "w") as f:
        json.dump(report, f, indent=4)

    print("\nReport saved:", filename)

    return filename


def send_report(file_path):

    choice = input("\nSend report to monitoring server? (yes/no): ")

    if choice.lower() != "yes":
        print("Report not sent.")
        return

    try:

        with open(file_path, "rb") as f:
            response = requests.post("URL:5000/report", files={"file": f})

        print("Report sent successfully")
        print("Server response:", response.text)

    except Exception as e:
        print("Failed to send report:", e)


def main():

    if not consent_prompt():
        print("Consent not provided. Exiting.")
        return

    report = generate_report()

    file_path = save_report(report)

    send_report(file_path)


if __name__ == "__main__":
    main()