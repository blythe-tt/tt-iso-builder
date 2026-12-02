#!/usr/bin/env python3
import glob
import json
import os
import re
import socket
import subprocess
import sys
import requests

# Disable SSL warnings if internal CA isn't loaded in live environment
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

ENV = "production"
LOOKUP_URL = f"https://{ENV}-lookup-service.local.turingtrust.co.uk"
IMAGING_URL = f"https://{ENV}-imaging-service.local.turingtrust.co.uk"
CCTK_BIN = "/opt/dell/dcc/cctk"

# ANSI Colors
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
MAGENTA = "\033[95m"
RESET = "\033[0m"

def read_sysfs(path, default=""):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            val = f.read().strip()
            return "" if val in ["None", "Not Specified", "To Be Filled By O.E.M."] else val
    except Exception:
        return default

def run_cmd(cmd):
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        return res.stdout.strip()
    except Exception:
        return ""

def ask_yes_no(prompt, default_yes=None):
    suffix = " [Y/n]: " if default_yes is True else (" [y/N]: " if default_yes is False else " [y/n]: ")
    while True:
        ans = input(prompt + suffix).strip().lower()
        if not ans and default_yes is not None:
            return default_yes
        if ans in ["y", "yes"]:
            return True
        if ans in ["n", "no"]:
            return False
        print(f"{YELLOW}Please answer y or n.{RESET}")

def check_network():
    for host in [f"{ENV}-imaging-service.local.turingtrust.co.uk", f"{ENV}-lookup-service.local.turingtrust.co.uk"]:
        try:
            socket.gethostbyname(host)
        except socket.gaierror:
            print(f"{RED}Unable to communicate with server ({host}), check network connection.{RESET}")
            input("Press Enter to exit...")
            sys.exit(1)

def get_bios_security_and_tags(vendor):
    """Checks BIOS password state, Computrace state, and reads SMBIOS Asset Tag."""
    sec = {
        "asset_tag": read_sysfs("/sys/class/dmi/id/chassis_asset_tag"),
        "admin_password_set": False,
        "computrace_status": "Unknown / Unsupported"
    }

    if re.search(r"Dell", vendor, re.I) and os.path.exists(CCTK_BIN):
        pwd_out = run_cmd([CCTK_BIN, "--setuppwd"])
        sec["admin_password_set"] = "is set" in pwd_out.lower()
        comp_out = run_cmd([CCTK_BIN, "--computrace"])
        if "=" in comp_out:
            sec["computrace_status"] = comp_out.split("=")[-1].strip()

    elif re.search(r"Lenovo", vendor, re.I):
        pwd_state = read_sysfs("/sys/class/firmware-attributes/thinklmi/authentication/Admin/is_enabled")
        sec["admin_password_set"] = (pwd_state == "1")
        comp = read_sysfs("/sys/class/firmware-attributes/thinklmi/attributes/ComputraceModuleActivation/current_value")
        if comp:
            sec["computrace_status"] = comp

    elif re.search(r"HP|Hewlett-Packard", vendor, re.I):
        pwd_state = read_sysfs("/sys/class/firmware-attributes/hp-wmi/authentication/Admin/is_enabled")
        sec["admin_password_set"] = (pwd_state == "1")
        comp = read_sysfs("/sys/class/firmware-attributes/hp-wmi/attributes/Embedded Security Device/current_value")
        if comp:
            sec["computrace_status"] = comp

    return sec

def collect_hardware_spec():
    vendor = read_sysfs("/sys/class/dmi/id/sys_vendor")
    spec = {
        "assetid": "",
        "make": vendor,
        "model_name": read_sysfs("/sys/class/dmi/id/product_name"),
        "model_family": read_sysfs("/sys/class/dmi/id/product_version"),
        "ram": "",
        "serialnumber": read_sysfs("/sys/class/dmi/id/product_serial"),
        "uuid": read_sysfs("/sys/class/dmi/id/product_uuid"),
        "form_factor": read_sysfs("/sys/class/dmi/id/chassis_type"),
        "os_name": "Linux Live Capture",
        "os_version": run_cmd(["uname", "-r"]),
        "for_sale": False,
        "hardware_test_results": {},
        "cpu_info": {"make": "", "model": "", "family": "", "cores": -1, "threads": -1, "cpu_count": 1},
        "memory_list": [],
        "gpu_list": [],
        "disk_list": [],
        "battery_list": [],
        "display_info": {"description": "", "resolution": ""}
    }

    # 1. CPU Info via lscpu
    lscpu_raw = run_cmd(["lscpu", "-J"])
    if lscpu_raw:
        fields = {item["field"].rstrip(":"): item["data"] for item in json.loads(lscpu_raw).get("lscpu", [])}
        sockets = int(fields.get("Socket(s)", 1))
        cores_per_socket = int(fields.get("Core(s) per socket", 1))
        threads_per_core = int(fields.get("Thread(s) per core", 1))
        spec["cpu_info"] = {
            "make": fields.get("Vendor ID", ""),
            "model": fields.get("Model name", ""),
            "family": fields.get("CPU family", ""),
            "cores": sockets * cores_per_socket,
            "threads": sockets * cores_per_socket * threads_per_core,
            "cpu_count": sockets
        }

    # 2. Memory Info via dmidecode
    dmi_mem = run_cmd(["dmidecode", "-t", "17"])
    total_gb = 0
    for block in dmi_mem.split("Memory Device"):
        if "Size:" not in block or "No Module Installed" in block:
            continue
        size_match = re.search(r"Size:\s*(\d+)\s*(MB|GB)", block)
        if not size_match:
            continue
        val, unit = int(size_match.group(1)), size_match.group(2)
        gb = val if unit == "GB" else round(val / 1024)
        total_gb += gb

        def extract(key):
            m = re.search(rf"{key}:\s*(.+)", block)
            return m.group(1).strip() if m else ""

        spec["memory_list"].append({
            "bank": extract("Bank Locator"),
            "channel": extract("Locator"),
            "memory_type": extract("Type"),
            "model": re.sub(r"[^\x20-\x7E]", "", extract("Part Number")),
            "serialnumber": extract("Serial Number"),
            "capacity": f"{gb} GB",
            "speed": extract("Speed").replace("MT/s", "Mhz")
        })
    spec["ram"] = f"{total_gb} GB"

    # 3. GPU Info via lspci
    lspci_out = run_cmd(["lspci", "-vmm", "-d", "::0300"])
    for block in lspci_out.split("\n\n"):
        if not block.strip():
            continue
        kv = dict(line.split(":\t", 1) for line in block.splitlines() if ":\t" in line)
        spec["gpu_list"].append({
            "make": kv.get("Vendor", ""),
            "model": kv.get("Device", ""),
            "vram": "-1",
            "driver_version": kv.get("Driver", ""),
            "driver_date": ""
        })

    # 4. Disk Info via lsblk (excluding USB/loop)
    lsblk_raw = run_cmd(["lsblk", "-J", "-b", "-d", "-o", "NAME,MODEL,SERIAL,SIZE,TRAN,TYPE"])
    if lsblk_raw:
        for dev in json.loads(lsblk_raw).get("blockdevices", []):
            if dev.get("type") != "disk" or dev.get("tran") in ["usb", None]:
                continue
            size_bytes = int(dev.get("size", 0))
            spec["disk_list"].append({
                "model": (dev.get("model") or "").strip(),
                "serialnumber": (dev.get("serial") or "").strip(),
                "capacity_bytes": str(size_bytes),
                "capacity_human": f"{round(size_bytes / (1024**3))} GB",
                "interface": (dev.get("tran") or "").upper(),
                "is_bootdrive": False,
                "partition_style": ""
            })

    # 5. Battery Info via sysfs
    for bat_path in sorted(glob.glob("/sys/class/power_supply/BAT*")):
        design = int(read_sysfs(f"{bat_path}/energy_full_design") or read_sysfs(f"{bat_path}/charge_full_design") or 0)
        full = int(read_sysfs(f"{bat_path}/energy_full") or read_sysfs(f"{bat_path}/charge_full") or 0)
        cycles = read_sysfs(f"{bat_path}/cycle_count", "-1")
        max_cap = f"{int((full / design) * 100)}%" if design > 0 else "-1"
        raw_make = read_sysfs(f"{bat_path}/manufacturer", "Unknown")
        spec["battery_list"].append({
            "make": raw_make if raw_make.isascii() else "Unknown",
            "model": read_sysfs(f"{bat_path}/model_name"),
            "design_capacity": str(design),
            "current_capacity": str(full),
            "maximum_capacity": max_cap,
            "cycle_count": int(cycles) if cycles.isdigit() else -1
        })

    # 6. Display Info via EDID
    for edid_path in glob.glob("/sys/class/drm/card*-*/edid"):
        if os.path.getsize(edid_path) > 0:
            edid_text = run_cmd(["edid-decode", edid_path])
            res_m = re.search(r"Detailed Timing Descriptors:.*?(\d{4})x(\d{3,4})\s+([\d.]+)\s+Hz", edid_text, re.S)
            size_m = re.search(r"Maximum image size:\s*(\d+)\s*cm\s*x\s*(\d+)\s*cm", edid_text)
            if res_m:
                w, h, hz = int(res_m.group(1)), int(res_m.group(2)), round(float(res_m.group(3)))
                diag_str = ""
                if size_m:
                    w_cm, h_cm = int(size_m.group(1)), int(size_m.group(2))
                    diag_in = round(((w_cm**2 + h_cm**2) ** 0.5) / 2.54, 1)
                    diag_str = f'{diag_in}" '
                if w >= 1920:
                    spec["display_info"]["resolution"] = f"{diag_str}{w} x {h} @{hz}hz"
                break

    return spec

def lookup_asset_by_serial(serial):
    if not serial:
        print(f"{YELLOW}Failed to get serial number from system.{RESET}")
        return ""
    print(f"Looking up asset number for serial: '{serial}'")
    payload = {"filter": {"SerialNumber": serial}, "requested_fields": ["Name"]}
    try:
        r = requests.post(f"{LOOKUP_URL}/lookup/Asset", json=payload, verify=False, timeout=10).json()
        if r.get("response_type") == "OK":
            asset_id = r["requested_data"]["Name"]
            print(f"{GREEN}Found asset: {asset_id}{RESET}")
            return asset_id
        for msg in r.get("message_list", []):
            print(f"{YELLOW}{msg}{RESET}")
    except Exception as e:
        print(f"{RED}Lookup error: {e}{RESET}")
    return ""

def prompt_asset_id(suggested_id=""):
    if suggested_id and ask_yes_no(f"Is ({suggested_id}) the correct Asset ID?", default_yes=True):
        return suggested_id

    while True:
        ans = input("Enter Asset ID: ").strip().upper()
        if not ans and suggested_id:
            ans = suggested_id
        if ans.isdigit() and 4 <= len(ans) < 8:
            ans = ans.zfill(8)
        if re.match(r"^(?!A00)[A0-9][0-9]{7}$", ans):
            return ans
        print(f"{RED}Error: Asset ID '{ans}' is invalid. Must be 8 chars, numeric or start with 'A', and not 'A00'.{RESET}")

def lookup_asset_info(asset_id):
    while True:
        payload = {"filter": {"Asset_Number__c": asset_id}, "requested_fields": ["Asset_Type__c", "PASS_141_TEST__c"]}
        try:
            r = requests.post(f"{LOOKUP_URL}/lookup/Asset", json=payload, verify=False, timeout=10).json()
            if r.get("response_type") == "OK":
                return r["requested_data"], asset_id
            for msg in r.get("message_list", []):
                print(f"{YELLOW}{msg}{RESET}")
        except Exception as e:
            print(f"{RED}Error contacting Lookup Service: {e}{RESET}")

        if ask_yes_no("Do you want to retry entering the Asset ID?"):
            asset_id = prompt_asset_id("")
        else:
            sys.exit(1)

def main():
    if os.geteuid() != 0:
        print(f"{RED}Must run as root.{RESET}")
        sys.exit(1)

    check_network()
    spec = collect_hardware_spec()
    bios_sec = get_bios_security_and_tags(spec["make"])

    print(f"\n{BLUE}--- Hardware & Firmware Summary ---{RESET}")
    print(f"Make/Model : {spec['make']} {spec['model_name']}")
    print(f"Serial     : {spec['serialnumber']}")
    print(f"BIOS Tag   : {bios_sec['asset_tag'] or 'None'}")
    print(f"BIOS Pwd   : {RED + 'SET (Alert Staff)' if bios_sec['admin_password_set'] else GREEN + 'Not Set'}{RESET}")
    print(f"Computrace : {bios_sec['computrace_status']}")
    print(f"Drives     : {len(spec['disk_list'])} detected")

    if bios_sec["admin_password_set"]:
        if not ask_yes_no(f"{RED}WARNING: BIOS Password is set. Continue anyway?{RESET}", default_yes=False):
            sys.exit(1)

    if not spec["disk_list"]:
        if not ask_yes_no(f"{YELLOW}WARNING: No storage drive detected. Continue?{RESET}", default_yes=True):
            sys.exit(1)

    spec["assetid"] = prompt_asset_id(lookup_asset_by_serial(spec["serialnumber"]))
    asset_info, spec["assetid"] = lookup_asset_info(spec["assetid"])

    post_data = {
        "before_install": True,
        "destination_list": ["Salesforce"],
        "ignore_verify": False,
        "dry_run": False,
        "spec": spec
    }

    if asset_info.get("PASS_141_TEST__c") == "PASS":
        post_data["confirmed_condition"] = True
    else:
        if ask_yes_no("Is this device in acceptable condition?"):
            post_data["confirmed_condition"] = True
        else:
            print(f"{RED}Hand this device to staff for triage.{RESET}")
            sys.exit(1)

    # POST Loop matching your PowerShell logic
    while True:
        print("\nPosting data to server...")
        try:
            resp = requests.post(f"{IMAGING_URL}/v1/post", json=post_data, verify=False, timeout=15).json()
        except Exception as e:
            print(f"{RED}Server communication failed: {e}{RESET}")
            sys.exit(1)

        for msg in resp.get("message_list", []):
            print(msg)

        status = resp.get("response_type")
        if status == "OK":
            print(f"{GREEN}Device verified and recorded in Salesforce.{RESET}")
            break
        elif status == "Verify":
            print(f"{YELLOW}Validation issues detected.{RESET}")
            if ask_yes_no("Retry entering Asset ID?"):
                post_data["spec"]["assetid"] = prompt_asset_id(post_data["spec"]["assetid"])
            elif ask_yes_no("Proceed anyway (ignore verify)?"):
                post_data["ignore_verify"] = True
            else:
                sys.exit(1)
        else:
            print(f"{RED}Asset failed validation ({status}). Notify Blythe or Steve.{RESET}")
            if ask_yes_no("Retry entering Asset ID?"):
                post_data["spec"]["assetid"] = prompt_asset_id(post_data["spec"]["assetid"])
            else:
                sys.exit(1)

    input("\nPress Enter to shutdown...")
    os.system("shutdown -h now")

if __name__ == "__main__":
    main()
