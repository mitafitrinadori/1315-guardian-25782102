import os
import csv
import time
import yaml
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from netmiko import ConnectHandler

INVENTORY_FILE = "inventory.yaml"
POLICY_FILE = "desired_state.yaml"

HOSTNAMES = {
    "R1-102": "Router-102",
    "CORE-102": "Switch-102",
    "S1-102": "S1-102",
    "S2-102": "S2-102",
    "S3-102": "S3-102",
    "S4-102": "S4-102",
    "S5-102": "S5-102"
}


def load_data():
    with open(INVENTORY_FILE) as f:
        inventory = yaml.safe_load(f)

    with open(POLICY_FILE) as f:
        policy = yaml.safe_load(f)

    return inventory, policy


def get_devices(inventory):
    devices = []

    for group, role in [("routers", "router"), ("switches", "switch")]:
        hosts = inventory["all"]["children"][group]["hosts"]

        for name, data in hosts.items():
            devices.append({
                "name": name,
                "role": role,
                "host": data["ansible_host"]
            })

    return devices


def short_name(name):
    return name.replace("-102", "")


def check_hostname(connection, device):
    actual = connection.find_prompt().strip()
    actual = actual.rstrip("#>").split("(")[0]
    expected = HOSTNAMES[device["name"]]

    status = "COMPLIANT" if actual == expected else "DRIFT"

    return "GS-01", "hostname", expected, actual, status


def check_syslog(connection, device, policy):
    expected = policy["syslog_server"]

    output = connection.send_command(
        "show running-config | include logging host"
    )

    actual = output.strip() or "logging host missing"

    status = "COMPLIANT" if expected in actual else "DRIFT"

    return "GS-02", "syslog", expected, actual, status


def check_loopback(connection, device, policy):
    loop = policy["router_policy"]["loopback"]

    name = loop["name"]
    ip = loop["ip"]
    description = loop["description"]

    config = connection.send_command(
        f"show running-config interface {name}"
    )

    brief = connection.send_command("show ip interface brief")

    ip_ok = ip in config
    description_ok = f"description {description}" in config

    up = False
    for line in brief.splitlines():
        parts = line.split()
        if parts and parts[0] == name and len(parts) >= 6:
            up = parts[-2].lower() == "up" and parts[-1].lower() == "up"

    status = "COMPLIANT" if ip_ok and description_ok and up else "DRIFT"

    if not up:
        actual = f"{name} shutdown or down"
    elif not ip_ok:
        actual = f"{name} IP missing or incorrect"
    elif not description_ok:
        actual = f"{name} description incorrect"
    else:
        actual = f"{ip} up; description OK"

    return "GS-03", "loopback", ip, actual, status


def check_vlan(connection, device, policy):
    vlan = policy["switch_policy"]["critical_vlan"]

    vlan_id = str(vlan["id"])
    vlan_name = vlan["name"]

    output = connection.send_command("show vlan brief")

    actual = "VLAN missing"

    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == vlan_id:
            actual = parts[1]
            break

    status = "COMPLIANT" if actual == vlan_name else "DRIFT"

    return "GS-04", "vlan", vlan_name, actual, status


def poll_device(device, policy, variables):
    connection = None
    results = []

    try:
        connection = ConnectHandler(
            device_type="cisco_ios",
            host=device["host"],
            username=variables["ansible_user"],
            password=variables["ansible_password"],
            secret=variables.get("ansible_become_password", "")
        )

        if variables.get("ansible_become", True):
            connection.enable()

        results.append(check_hostname(connection, device))
        results.append(check_syslog(connection, device, policy))

        if device["role"] == "router":
            results.append(check_loopback(connection, device, policy))
        else:
            results.append(check_vlan(connection, device, policy))

    except Exception as error:
        codes = (
            ["GS-01", "GS-02", "GS-03"]
            if device["role"] == "router"
            else ["GS-01", "GS-02", "GS-04"]
        )

        for code in codes:
            results.append((
                code, "connection", "-",
                str(error), "UNREACHABLE"
            ))

    finally:
        if connection:
            connection.disconnect()

    return device, results


def poll_all(devices, policy, variables):
    start = time.time()
    results = []

    with ThreadPoolExecutor(max_workers=7) as executor:
        futures = [
            executor.submit(poll_device, d, policy, variables)
            for d in devices
        ]

        for future in as_completed(futures):
            results.append(future.result())

    return sorted(results, key=lambda x: x[0]["name"]), time.time() - start


def main():
    inventory, policy = load_data()

    devices = get_devices(inventory)
    variables = inventory["all"]["vars"]

    interval = policy["guardian"]["poll_interval"]
    npm = str(policy["npm_xyz"])
    csv_file = f"monitoring_log_{npm}.csv"

    new_file = (
        not os.path.exists(csv_file)
        or os.path.getsize(csv_file) == 0
    )

    cycle = 0

    with open(csv_file, "a", newline="") as f:
        writer = csv.writer(f)

        if new_file:
            writer.writerow([
                "timestamp", "cycle", "device", "code",
                "item", "expected", "actual", "status", "action"
            ])

        names = ", ".join(short_name(d["name"]) for d in devices)

        print(f"[GUARDIAN-{npm}] monitoring {names} every {interval}s")
        print("Mode: WATCH ONLY | CSV action: NONE")

        try:
            while True:
                cycle += 1
                timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                print(f"\n[{timestamp}] === cycle {cycle} ===")

                results, elapsed = poll_all(
                    devices, policy, variables
                )

                row_count = 0

                for device, checks in results:
                    name = short_name(device["name"])

                    for code, item, expected, actual, status in checks:
                        display = "OK" if status == "COMPLIANT" else status

                        if code == "GS-01":
                            message = f"hostname: {actual}"
                        elif code == "GS-02":
                            message = f"syslog: {actual}"
                        elif code == "GS-03":
                            message = f"loopback: {actual}"
                        else:
                            message = f"vlan: {actual}"

                        print(f"[{display}] {name} {code} {message}")

                        writer.writerow([
                            timestamp, cycle, device["name"], code,
                            item, expected, actual, status, "NONE"
                        ])

                        row_count += 1

                f.flush()

                print(f"polled {len(devices)} devices in {elapsed:.2f}s")
                print(f"CSV rows written: {row_count}")

                time.sleep(interval)

        except KeyboardInterrupt:
            print("\nGuardian stopped. CSV saved:", csv_file)


if __name__ == "__main__":
    main()
