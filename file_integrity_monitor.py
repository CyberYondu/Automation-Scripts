import os
import hashlib
import json
import time
import win32security  # Windows only

# Folder to save baseline and reports
REPORT_FOLDER = "received_reports"
BASELINE_FILE = os.path.join(REPORT_FOLDER, "baseline_hashes.json")


def ensure_folder():
    """Ensure the report folder exists."""
    if not os.path.exists(REPORT_FOLDER):
        os.makedirs(REPORT_FOLDER)


def calculate_hash(filepath):
    """Calculate SHA-256 hash of a file."""
    sha256 = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            while True:
                chunk = f.read(4096)
                if not chunk:
                    break
                sha256.update(chunk)
        return sha256.hexdigest()
    except:
        return None


def get_file_owner(filepath):
    """Return the owner of a file (Windows only)."""
    try:
        sd = win32security.GetFileSecurity(
            filepath, win32security.OWNER_SECURITY_INFORMATION
        )
        owner_sid = sd.GetSecurityDescriptorOwner()
        name, domain, _ = win32security.LookupAccountSid(None, owner_sid)
        return f"{domain}\\{name}"
    except:
        return "Unknown"


def scan_directory(directory):
    """Scan a directory recursively and return {filepath: hash} dictionary."""
    hashes = {}
    for root, dirs, files in os.walk(directory):
        for file in files:
            path = os.path.join(root, file)
            file_hash = calculate_hash(path)
            if file_hash:
                hashes[path] = file_hash
    return hashes


def save_baseline(data):
    """Save baseline to JSON in received_reports folder."""
    ensure_folder()
    with open(BASELINE_FILE, "w") as f:
        json.dump(data, f, indent=4)
    print(f"Baseline saved/updated: {BASELINE_FILE}")


def load_baseline():
    """Load baseline if it exists."""
    if os.path.exists(BASELINE_FILE):
        with open(BASELINE_FILE, "r") as f:
            return json.load(f)
    return None


def compare_hashes(old, new):
    """Compare two hash dictionaries and print changes with file owners."""
    changes_detected = False

    for file, hash_value in old.items():
        if file not in new:
            owner = get_file_owner(file)
            print(f"[DELETED] {file} | Owner: {owner}")
            changes_detected = True
        elif new[file] != hash_value:
            owner = get_file_owner(file)
            print(f"[MODIFIED] {file} | Owner: {owner}")
            changes_detected = True

    for file in new:
        if file not in old:
            owner = get_file_owner(file)
            print(f"[NEW FILE] {file} | Owner: {owner}")
            changes_detected = True

    if not changes_detected:
        print("No changes detected.")


def monitor(directory, interval=10):

    ensure_folder()
    baseline = load_baseline()

    if baseline:
        print(f"Existing baseline loaded. Monitoring directory: {directory}")
    else:
        print("No baseline found. Creating one...")
        baseline = scan_directory(directory)
        save_baseline(baseline)
        print("Baseline created. Starting monitoring...")

    while True:
        current_state = scan_directory(directory)
        print("\nScanning for changes...")
        compare_hashes(baseline, current_state)
        # Update baseline automatically
        save_baseline(current_state)
        baseline = current_state
        time.sleep(interval)


def main():
    directory = input("Enter directory to monitor: ").strip()
    if not os.path.exists(directory):
        print("Directory does not exist. Exiting.")
        return
    print(f"Monitoring directory: {directory}")
    monitor(directory)


if __name__ == "__main__":
    main()