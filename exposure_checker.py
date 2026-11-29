
import csv
import ipaddress
import json
import os
import socket
import sys
import urllib.request
from datetime import datetime

# ---------------------------------------------------------------------------
# Settings (change them here)
# ---------------------------------------------------------------------------
FOLDER = os.path.dirname(os.path.abspath(__file__))   # folder this file is in
TARGETS_FILE = os.path.join(FOLDER, "data", "targets.txt")
PORTS_FILE = os.path.join(FOLDER, "data", "ports.txt")
REPORT_FOLDER = os.path.join(FOLDER, "reports")

# Windows takes about 2 seconds to refuse a connection to a closed local port,
# so 3 seconds stops closed ports being wrongly shown as FILTERED.
TIMEOUT = 3.0
BANNER_TIMEOUT = 1.0     # how long to wait for a service to say something

# Non-local IPs are rejected unless you add them here on purpose.
APPROVED_TARGETS = []

# Ports that are risky if open (used for the HIGH risk level)
RISKY_PORTS = [21, 23, 445, 3389]

# Used to sort the report so the highest risk comes first
RISK_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}


# ---------------------------------------------------------------------------
# Loading input
# ---------------------------------------------------------------------------
def read_file_lines(filename):
    """Read a text file and return its lines (skips blank lines and # comments)."""
    lines = []
    with open(filename, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            if line != "" and not line.startswith("#"):
                lines.append(line)
    return lines


def load_ports(filename):
    """Read the ports file. Returns a list of valid ports and a list of problems."""
    ports = []
    problems = []
    for line in read_file_lines(filename):
        # check it is a number
        if not line.isdigit():
            problems.append("Ignored '" + line + "': not a number")
        else:
            port = int(line)
            if port < 1 or port > 65535:
                problems.append("Ignored '" + line + "': must be between 1 and 65535")
            elif port in ports:
                problems.append("Ignored duplicate port " + line)
            else:
                ports.append(port)
    return ports, problems


def check_target_allowed(target):
    """Check a target is allowed. Returns (True/False, reason)."""
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        return False, "'" + target + "' is not a valid IP address"

    if address.is_loopback:
        return True, "local address"
    elif target in APPROVED_TARGETS:
        return True, "non-local target approved in APPROVED_TARGETS"
    else:
        return False, "rejected: not a local address (outside project scope)"


# ---------------------------------------------------------------------------
# Network checks
# ---------------------------------------------------------------------------
def check_port(host, port):
    """Try a TCP connection. Returns (state, detail)."""
    try:
        connection = socket.create_connection((host, port), timeout=TIMEOUT)
        connection.close()
        return "OPEN", "connection accepted"
    except ConnectionRefusedError:
        return "CLOSED", "connection refused (nothing is listening)"
    except socket.timeout:
        return "FILTERED", "no reply (a firewall may be blocking it)"
    except OSError as error:
        return "ERROR", "could not check: " + str(error)


def get_banner(host, port):
    """Connect and read the text the service sends by itself (its banner)."""
    try:
        connection = socket.create_connection((host, port), timeout=BANNER_TIMEOUT)
        connection.settimeout(BANNER_TIMEOUT)
        data = connection.recv(200)      # read at most 200 bytes
        connection.close()
        return data.decode("utf-8", errors="replace").strip()
    except OSError:
        return ""      # no banner (service stayed quiet or timed out)


def get_http_info(host, port):
    """Send one normal HTTP GET request. Returns a dictionary or None."""
    url = "http://" + host + ":" + str(port) + "/"
    try:
        response = urllib.request.urlopen(url, timeout=TIMEOUT)
        info = {
            "status": str(response.status) + " " + response.reason,
            "content_type": response.headers.get("Content-Type", "unknown"),
        }
        response.close()
        return info
    except Exception:
        return None    # any problem means this is not a normal web service


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------
def rate_risk(port, state, service):
    """Give a port a risk level and a short explanation.

    An open port is exposure, not automatically a vulnerability.
    """
    if state == "CLOSED":
        return "INFO", "Nothing is listening, so there is no exposure on this port."
    elif state == "FILTERED":
        return "LOW", "No reply. A firewall may be blocking it - check manually."
    elif state == "ERROR":
        return "INFO", "The check could not finish, so the result is not certain."
    elif port in RISKY_PORTS:
        return "HIGH", "This port is commonly attacked and should rarely be open."
    elif service == "http":
        return "MEDIUM", "Web service over plain HTTP (not encrypted). Check what it shows and who can reach it."
    elif service == "banner":
        return "LOW", "Service shows a banner. Version details help attackers identify it. Check it is expected."
    else:
        return "MEDIUM", "Open port, unknown service. Find out which program is using it."


def scan_port(host, port):
    """Run all checks on one port. Returns a dictionary with the results."""
    state, detail = check_port(host, port)

    service = ""
    banner = ""
    http_status = ""
    content_type = ""

    if state == "OPEN":
        banner = get_banner(host, port)
        if banner != "":
            service = "banner"
        else:
            http_info = get_http_info(host, port)
            if http_info is not None:
                service = "http"
                http_status = http_info["status"]
                content_type = http_info["content_type"]
            else:
                service = "unknown"

    risk, meaning = rate_risk(port, state, service)

    result = {
        "target": host,
        "port": port,
        "state": state,
        "risk": risk,
        "service": service,
        "banner": banner,
        "http_status": http_status,
        "content_type": content_type,
        "detail": detail,
        "meaning": meaning,
    }
    return result


def count_results(results):
    """Count how many ports are in each state and find the highest risk."""
    counts = {"total": len(results), "OPEN": 0, "CLOSED": 0,
              "FILTERED": 0, "ERROR": 0, "highest_risk": "INFO"}
    for result in results:
        counts[result["state"]] = counts[result["state"]] + 1
        if RISK_ORDER[result["risk"]] > RISK_ORDER[counts["highest_risk"]]:
            counts["highest_risk"] = result["risk"]
    return counts


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------
def risk_number(result):
    """Used to sort results by risk."""
    return RISK_ORDER[result["risk"]]


def make_report_text(results, counts, rejected, warnings, time_text):
    """Build the report as one string of text."""
    text = "=" * 70 + "\n"
    text += "LOCAL NETWORK EXPOSURE REPORT\n"
    text += "=" * 70 + "\n"
    text += "Generated: " + time_text + "\n"
    text += "Scope:     localhost only (127.0.0.1)\n\n"

    text += "SUMMARY\n" + "-" * 70 + "\n"
    text += "Ports checked : " + str(counts["total"]) + "\n"
    text += "OPEN          : " + str(counts["OPEN"]) + "\n"
    text += "CLOSED        : " + str(counts["CLOSED"]) + "\n"
    if counts["FILTERED"] > 0 or counts["ERROR"] > 0:
        text += "FILTERED      : " + str(counts["FILTERED"]) + "\n"
        text += "ERROR         : " + str(counts["ERROR"]) + "\n"
    text += "Highest risk  : " + counts["highest_risk"] + "\n\n"

    text += "PORT DETAILS (highest risk first)\n" + "-" * 70 + "\n"
    sorted_results = sorted(results, key=risk_number, reverse=True)
    for r in sorted_results:
        text += r["target"] + ":" + str(r["port"]) + "  " + r["state"] + "  (risk: " + r["risk"] + ")\n"
        text += "    detail  : " + r["detail"] + "\n"
        if r["service"] != "":
            text += "    service : " + r["service"] + "\n"
        if r["banner"] != "":
            text += "    banner  : " + r["banner"] + "\n"
        if r["http_status"] != "":
            text += "    http    : " + r["http_status"] + " | " + r["content_type"] + "\n"
        text += "    meaning : " + r["meaning"] + "\n\n"

    if len(rejected) > 0:
        text += "REJECTED TARGETS (outside scope)\n" + "-" * 70 + "\n"
        for item in rejected:
            text += "  - " + item + "\n"
        text += "\n"

    if len(warnings) > 0:
        text += "WARNINGS\n" + "-" * 70 + "\n"
        for item in warnings:
            text += "  - " + item + "\n"
        text += "\n"

    text += "HOW TO READ THIS REPORT\n" + "-" * 70 + "\n"
    text += "OPEN means a program is accepting connections on that port. This is\n"
    text += "exposure, not automatically a vulnerability. It matters when the service\n"
    text += "is unexpected, out of date, has no login, or can be reached by people who\n"
    text += "should not reach it. CLOSED means the connection was refused, so nothing\n"
    text += "is listening on that port right now.\n"
    return text


def save_reports(results, counts, report_text, name_time):
    """Save the report as TXT, CSV and JSON. Returns the list of file names."""
    os.makedirs(REPORT_FOLDER, exist_ok=True)
    base = os.path.join(REPORT_FOLDER, "exposure_report_" + name_time)

    # TXT
    with open(base + ".txt", "w", encoding="utf-8") as file:
        file.write(report_text)

    # CSV (one row per port)
    columns = ["target", "port", "state", "risk", "service", "banner",
               "http_status", "content_type", "detail", "meaning"]
    with open(base + ".csv", "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        for result in results:
            writer.writerow(result)

    # JSON
    with open(base + ".json", "w", encoding="utf-8") as file:
        json.dump({"summary": counts, "results": results}, file, indent=2)

    return [base + ".txt", base + ".csv", base + ".json"]


# ---------------------------------------------------------------------------
# Main program
# ---------------------------------------------------------------------------
def main():
    # 1. Load the input files
    try:
        targets = read_file_lines(TARGETS_FILE)
        ports, warnings = load_ports(PORTS_FILE)
    except FileNotFoundError as error:
        print("[ERROR] Input file not found: " + str(error.filename))
        return 2
    except PermissionError as error:
        print("[ERROR] No permission to read: " + str(error.filename))
        return 2
    except UnicodeDecodeError:
        print("[ERROR] An input file is not valid text (UTF-8).")
        return 2

    if len(targets) == 0:
        print("[ERROR] The targets file is empty.")
        return 2
    if len(ports) == 0:
        print("[ERROR] No valid ports were found in the ports file.")
        return 2

    # 2. Check every target is allowed (local only)
    allowed_targets = []
    rejected = []
    for target in targets:
        allowed, reason = check_target_allowed(target)
        if allowed:
            allowed_targets.append(target)
        else:
            rejected.append(target + ": " + reason)

    if len(allowed_targets) == 0:
        print("[ERROR] No allowed targets. Rejected:")
        for item in rejected:
            print("   - " + item)
        return 2

    # 3. Scan every port on every allowed target
    time_text = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print("[*] Checking " + str(len(ports)) + " port(s) on " + ", ".join(allowed_targets) + " ...")
    results = []
    for target in allowed_targets:
        for port in ports:
            results.append(scan_port(target, port))

    counts = count_results(results)
    if counts["OPEN"] == 0:
        warnings.append("No ports were open. Is local_test_services.py running in another terminal?")

    # 4. Show and save the report
    report_text = make_report_text(results, counts, rejected, warnings, time_text)
    print(report_text)

    name_time = datetime.now().strftime("%Y%m%d_%H%M%S")
    try:
        files = save_reports(results, counts, report_text, name_time)
    except OSError as error:
        print("[ERROR] Could not save the reports: " + str(error))
        return 1

    print("[+] Reports saved:")
    for name in files:
        print("    " + name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
