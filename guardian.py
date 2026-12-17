import os
import csv
import time
import yaml
import subprocess
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from netmiko import ConnectHandler

INVENTORY_FILE = "inventory.yaml"
POLICY_FILE = "desired_state.yaml"
PLAYBOOK = "deploy_golden.yaml"

MAX_HEAL_ATTEMPTS = 3

DEVICE_ORDER = [
    "R1-102", "CORE-102", "S1-102",
    "S2-102", "S3-102", "S4-102", "S5-102"
]

HOSTNAMES = {
    name: name for name in DEVICE_ORDER
}

LABELS = {
    "hostname": "GS-01 hostname",
    "syslog": "GS-02 syslog",
    "loopback": "GS-03 Loopback102",
    "vlan": "GS-04 VLAN 602"
}

incident = None


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def load_data():
    with open(INVENTORY_FILE) as f:
        inventory = yaml.safe_load(f)

    with open(POLICY_FILE) as f:
        policy = yaml.safe_load(f)

    return inventory, policy


def get_devices(inventory):
    devices = {}

    for group in ["routers", "switches"]:
        hosts = inventory["all"]["children"][group]["hosts"]

        for name, data in hosts.items():
            devices[name] = {
                "name": name,
                "host": data["ansible_host"]
            }

    return devices


def connect_device(device, variables):
    params = {
        "device_type": "cisco_ios",
        "host": device["host"],
        "username": variables["ansible_user"],
        "password": variables["ansible_password"],
        "timeout": 20,
        "fast_cli": False
    }

    secret = variables.get("ansible_become_password", "")

    if secret:
        params["secret"] = secret

    connection = ConnectHandler(**params)

    if variables.get("ansible_become", True):
        connection.enable()

    return connection


def check_hostname(connection, name):
    output = connection.send_command(
        "show running-config | include ^hostname"
    )

    expected = "hostname " + HOSTNAMES[name]
    actual = output.strip() or "missing"

    status = "COMPLIANT" if actual == expected else "DRIFT"

    return "hostname", expected, actual, status


def check_syslog(connection, policy):
    expected = "logging host " + str(policy["syslog_server"])

    output = connection.send_command(
        "show running-config | include ^logging host"
    )

    actual = output.strip() or "missing"
    lines = [line.strip() for line in output.splitlines()]

    status = "COMPLIANT" if expected in lines else "DRIFT"

    return "syslog", expected, actual, status


def check_loopback(connection, policy):
    loop = policy["router_policy"]["loopback"]

    name = loop["name"]
    ip = str(loop["ip"])
    mask = str(loop["mask"])
    description = str(loop["description"])

    config = connection.send_command(
        "show running-config interface " + name
    )

    brief = connection.send_command("show ip interface brief")

    lines = [line.strip() for line in config.splitlines()]

    ip_ok = "ip address " + ip + " " + mask in lines
    description_ok = "description " + description in lines

    interface_up = False

    for line in brief.splitlines():
        parts = line.split()

        if parts and parts[0] == name and len(parts) >= 6:
            interface_up = (
                parts[-2].lower() == "up"
                and parts[-1].lower() == "up"
            )

    expected = "up + " + ip + "/32 + " + description

    if not interface_up:
        actual = "shutdown or down"
    elif not ip_ok:
        actual = "Loopback IP incorrect"
    elif not description_ok:
        actual = "Loopback description incorrect"
    else:
        actual = ip + " up; description OK"

    status = (
        "COMPLIANT"
        if interface_up and ip_ok and description_ok
        else "DRIFT"
    )

    return "loopback", expected, actual, status


def check_vlan(connection, policy):
    vlan = policy["switch_policy"]["critical_vlan"]

    vlan_id = str(vlan["id"])
    vlan_name = str(vlan["name"])

    output = connection.send_command("show vlan brief")

    actual = "missing"

    for line in output.splitlines():
        parts = line.split()

        if parts and parts[0] == vlan_id:
            actual = line.strip()
            break

    parts = actual.split()

    valid = (
        len(parts) >= 3
        and parts[1] == vlan_name
        and parts[2].lower() == "active"
    )

    return (
        "vlan",
        vlan_name,
        actual,
        "COMPLIANT" if valid else "DRIFT"
    )


def poll_device(device, policy, variables):
    connection = None
    results = []

    try:
        connection = connect_device(device, variables)
        name = device["name"]

        results.append(check_hostname(connection, name))
        results.append(check_syslog(connection, policy))

        if name == "R1-102":
            results.append(check_loopback(connection, policy))
        else:
            results.append(check_vlan(connection, policy))

        return results, None

    except Exception as error:
        return None, str(error)

    finally:
        if connection:
            connection.disconnect()


def prepare_csv(filename):
    new_file = (
        not os.path.exists(filename)
        or os.path.getsize(filename) == 0
    )

    file = open(filename, "a", newline="")
    writer = csv.writer(file)

    if new_file:
        writer.writerow([
            "timestamp", "cycle", "device", "code",
            "item", "expected", "actual", "status", "action"
        ])

    return file, writer


def log_row(writer, cycle, name, item, expected,
            actual, status, action):

    writer.writerow([
        now(),
        cycle,
        name,
        LABELS[item],
        item,
        expected,
        actual,
        status,
        action
    ])


def run_autoheal(targets, attempt):
    limit = ",".join(targets)

    command = [
        "ansible-playbook",
        "-i", INVENTORY_FILE,
        PLAYBOOK,
        "--limit", limit
    ]

    command_text = " ".join(command)

    print("[AUTO-HEAL] attempt {}/{}".format(
        attempt, MAX_HEAL_ATTEMPTS
    ))

    print("$ " + command_text)

    try:
        process = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=180
        )

        if process.stdout:
            print(process.stdout)

        if process.stderr:
            print(process.stderr)

        print("Exit code:", process.returncode)

        output = process.stdout or ""
        recap_position = output.find("PLAY RECAP")

        if recap_position >= 0:
            recap = output[recap_position:].strip()
        else:
            recap = "PLAY RECAP tidak ditemukan."

        return {
            "command": command_text,
            "exit_code": process.returncode,
            "recap": recap
        }

    except subprocess.TimeoutExpired:
        print("[ERROR] Ansible timeout")

        return {
            "command": command_text,
            "exit_code": 124,
            "recap": "Ansible timeout."
        }

    except Exception as error:
        print("[ERROR]", error)

        return {
            "command": command_text,
            "exit_code": 1,
            "recap": str(error)
        }


def save_incident_report(incident):
    filename = "incident_report_102.md"

    with open(filename, "a") as f:
        f.write("# Incident Report 102\n\n")

        f.write("## Incident #1\n\n")

        f.write("### Incident Summary\n\n")
        f.write("- Variant: C\n")
        f.write("- NPM: 25782102\n")
        f.write("- Detected at: " + incident["detected"] + "\n")
        f.write("- Affected devices: ")
        f.write(", ".join(incident["devices"]) + "\n")
        f.write("- Total AUTO-HEAL attempts: ")
        f.write(str(incident["attempts"]) + "\n\n")

        f.write("### Detection Details\n\n")

        for check in incident["details"]:
            f.write("- Device: " + check["device"] + "\n")
            f.write("  - Check: " + check["check"] + "\n")
            f.write("  - Expected: " + check["expected"] + "\n")
            f.write("  - Actual: " + check["actual"] + "\n\n")

        f.write("### AUTO-HEAL Execution\n\n")

        if not incident["attempt_logs"]:
            f.write("Tidak ada percobaan AUTO-HEAL yang tercatat.\n\n")

        for attempt in incident["attempt_logs"]:
            f.write(
                "#### Attempt {}/{}\n\n".format(
                    attempt["number"],
                    MAX_HEAL_ATTEMPTS
                )
            )

            f.write("- Command: `" + attempt["command"] + "`\n")
            f.write("- Exit code: ")
            f.write(str(attempt["exit_code"]) + "\n\n")

            f.write("PLAY RECAP:\n\n")
            f.write("```text\n")
            f.write(attempt["recap"])
            f.write("\n```\n\n")

        f.write("### Recovery Verification\n\n")
        f.write("- Recovered at: ")
        f.write(incident["recovered_at"] + "\n")

        f.write("- Recovery time: ")
        f.write(incident["recovery_time"] + "\n")

        f.write("- Status: VERIFIED_RECOVERED\n")
        f.write("- Final result: All devices compliant.\n\n")

        f.write("---\n\n")


def main():
    global incident

    inventory, policy = load_data()

    devices = get_devices(inventory)
    variables = inventory["all"]["vars"]

    missing = [n for n in DEVICE_ORDER if n not in devices]

    if missing:
        print("[ERROR] Missing inventory:", missing)
        return

    interval = int(policy["guardian"]["poll_interval"])

    max_attempts = int(
        policy["guardian"].get("max_heal_attempts", 3)
    )

    npm = str(policy["npm_xyz"])

    csv_file = "monitoring_log_{}.csv".format(npm)

    file, writer = prepare_csv(csv_file)

    print(
        "[GUARDIAN-{}] monitoring R1, CORE, S1, S2, S3, S4, S5 every {}s"
        .format(npm, interval)
    )

    print("Mode: WATCH + AUTO-HEAL + ESCALATION")
    print("Maximum attempts:", max_attempts)

    cycle = 0

    try:
        while True:
            cycle += 1

            print("\n[{}] === cycle {} ===".format(now(), cycle))

            results = {}
            start = time.time()

            with ThreadPoolExecutor(max_workers=7) as executor:
                futures = {
                    executor.submit(
                        poll_device,
                        devices[name],
                        policy,
                        variables
                    ): name
                    for name in DEVICE_ORDER
                }

                for future in as_completed(futures):
                    results[futures[future]] = future.result()

            elapsed = time.time() - start

            drift_devices = []
            all_compliant = True
            current_checks = {}

            for name in DEVICE_ORDER:
                checks, error = results[name]

                short = name.replace("-102", "")

                if error:
                    all_compliant = False

                    print("[UNREACHABLE] {} {}".format(
                        short, error
                    ))

                    continue

                for item, expected, actual, status in checks:
                    current_checks[(name, item)] = (
                        expected,
                        actual,
                        status
                    )

                    if status == "COMPLIANT":
                        print("[OK] {} {}".format(
                            short,
                            LABELS[item]
                        ))

                        action = "NONE"

                    else:
                        all_compliant = False

                        print("[DRIFT] {} {}".format(
                            short,
                            LABELS[item]
                        ))

                        print("  Expected:", expected)
                        print("  Actual  :", actual)

                        action = "TRIGGER_ANSIBLE"

                        if name not in drift_devices:
                            drift_devices.append(name)

                    log_row(
                        writer,
                        cycle,
                        name,
                        item,
                        expected,
                        actual,
                        status,
                        action
                    )

            print("polled 7 devices in {:.2f}s".format(elapsed))

            # Recovery hanya dicatat setelah satu siklus
            # penuh menunjukkan seluruh perangkat COMPLIANT.

            if all_compliant and incident is not None:
                recovery = time.time() - incident["start_time"]

                recovery_text = "{:.2f} seconds".format(recovery)

                for name, item in incident["checks"]:
                    expected, actual, status = current_checks[
                        (name, item)
                    ]

                    log_row(
                        writer,
                        cycle,
                        name,
                        item,
                        expected,
                        actual,
                        "VERIFIED_RECOVERED",
                        "RECOVERED"
                    )

                incident["recovery_time"] = recovery_text
                incident["recovered_at"] = now()

                print("[RECOVERED] incident #1 closed")
                print("Time to recover:", recovery_text)

                save_incident_report(incident)

                incident = None

            elif drift_devices:
                if incident is None:
                    incident = {
                        "detected": now(),
                        "start_time": time.time(),
                        "attempts": 0,
                        "devices": [],
                        "checks": set(),
                        "details": [],
                        "attempt_logs": []
                    }

                for name in drift_devices:
                    if name not in incident["devices"]:
                        incident["devices"].append(name)

                for name in drift_devices:
                    checks, error = results[name]

                    if not error:
                        for item, expected, actual, status in checks:
                            if status == "DRIFT":
                                incident["checks"].add(
                                    (name, item)
                                )

                                already_recorded = any(
                                    detail["device"] == name
                                    and detail["check"] == LABELS[item]
                                    for detail in incident["details"]
                                )

                                if not already_recorded:
                                    incident["details"].append({
                                        "device": name,
                                        "check": LABELS[item],
                                        "expected": expected,
                                        "actual": actual
                                    })

                if incident["attempts"] < max_attempts:
                    incident["attempts"] += 1

                    attempt_result = run_autoheal(
                        drift_devices,
                        incident["attempts"]
                    )

                    incident["attempt_logs"].append({
                        "number": incident["attempts"],
                        "command": attempt_result["command"],
                        "exit_code": attempt_result["exit_code"],
                        "recap": attempt_result["recap"]
                    })

                else:
                    print("[ESCALATE] Maximum heal attempts reached")

            file.flush()

            time.sleep(interval)

    except KeyboardInterrupt:
        print("\nMonitoring stopped.")
        print("CSV saved:", csv_file)

    finally:
        file.close()


if __name__ == "__main__":
    main()
