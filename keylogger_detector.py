"""
Simple Keylogger Detector
=========================
Detects suspicious processes that may be keyloggers by:
  1. Scanning running processes for suspicious names/paths
  2. Detecting keyboard hook registrations (pynput / keyboard library usage)
  3. Checking for known keylogger signatures in process names & cmdlines
  4. Real-time monitoring for new suspicious processes
  5. Generating a JSON + text report of all findings

Platform: Windows / Linux (Ubuntu)
Usage:
    python keylogger_detector.py --scan          # one-shot scan
    python keylogger_detector.py --realtime      # continuous monitoring
    python keylogger_detector.py --scan --report # scan + save report
"""

import os
import sys
import json
import time
import argparse
import datetime
import platform

try:
    import psutil
except ImportError:
    print("[ERROR] psutil not installed. Run: pip install psutil")
    sys.exit(1)

# ─────────────────────────────────────────────
# SIGNATURE DATABASE
# ─────────────────────────────────────────────
KNOWN_KEYLOGGER_NAMES = [
    "keylogger", "keylog", "klogger", "keycapture", "keystroke",
    "spyware", "ratty", "reveng_rat", "darkcomet", "njrat",
    "ardamax", "refog", "actual_spy", "spyrix", "all_in_one_keylogger",
    "elite_keylogger", "best_keylogger", "logkeys", "pykeylogger",
    "hooklogger", "inputlog",
]

SUSPICIOUS_MODULES = [
    "pynput", "keyboard", "keylogger", "hook", "inputhook",
    "kbhook", "rawhook", "setwindowshookex",
]

SUSPICIOUS_CMDLINE_KEYWORDS = [
    "pynput", "keyboard.listener", "on_press", "on_release",
    "keylogger", "keystroke", "hook_keyboard", "setwindowshookex",
    "logkeys", "xinput",
]

SUSPICIOUS_FILE_EXTENSIONS = [".log", ".keylog", ".kl", ".keys"]

COMMON_LOG_DIRS = [
    os.path.expanduser("~"),
    os.path.join(os.path.expanduser("~"), "Documents"),
    os.path.join(os.path.expanduser("~"), "AppData", "Roaming") if platform.system() == "Windows" else "/tmp",
    "/tmp",
]

# ─────────────────────────────────────────────
# COLORS (terminal)
# ─────────────────────────────────────────────
class Color:
    RED    = "\033[91m"
    YELLOW = "\033[93m"
    GREEN  = "\033[92m"
    CYAN   = "\033[96m"
    BOLD   = "\033[1m"
    RESET  = "\033[0m"

def red(s):    return f"{Color.RED}{s}{Color.RESET}"
def yellow(s): return f"{Color.YELLOW}{s}{Color.RESET}"
def green(s):  return f"{Color.GREEN}{s}{Color.RESET}"
def cyan(s):   return f"{Color.CYAN}{s}{Color.RESET}"
def bold(s):   return f"{Color.BOLD}{s}{Color.RESET}"

# ─────────────────────────────────────────────
# DETECTION ENGINE
# ─────────────────────────────────────────────

findings = []   # global list of detected threats

def log_finding(pid, name, reason, severity="HIGH", exe=None, cmdline=None):
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entry = {
        "timestamp": ts,
        "pid": pid,
        "name": name,
        "exe": exe or "N/A",
        "cmdline": cmdline or "N/A",
        "reason": reason,
        "severity": severity,
    }
    findings.append(entry)
    color = red if severity == "HIGH" else yellow
    print(color(f"  [!] ALERT [{severity}] PID={pid} | {name}"))
    print(f"       Reason  : {reason}")
    print(f"       EXE     : {exe or 'N/A'}")
    print(f"       Time    : {ts}")
    print()


def check_process(proc):
    """Run all checks on a single psutil.Process object."""
    try:
        name    = proc.name().lower()
        pid     = proc.pid
        exe     = proc.exe() if hasattr(proc, 'exe') else ""
        cmdline = " ".join(proc.cmdline()).lower() if proc.cmdline() else ""
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return

    # 1. Name-based signature match
    for sig in KNOWN_KEYLOGGER_NAMES:
        if sig in name:
            log_finding(pid, proc.name(), f"Process name matches keylogger signature '{sig}'",
                        severity="HIGH", exe=exe, cmdline=cmdline)
            return

    # 2. Command-line keyword match
    for kw in SUSPICIOUS_CMDLINE_KEYWORDS:
        if kw in cmdline:
            log_finding(pid, proc.name(), f"Command-line contains suspicious keyword '{kw}'",
                        severity="HIGH", exe=exe, cmdline=cmdline)
            return

    # 3. Loaded module check (Linux /proc maps or Windows modules)
    try:
        if platform.system() == "Linux":
            maps_file = f"/proc/{pid}/maps"
            if os.path.exists(maps_file):
                with open(maps_file, "r", errors="ignore") as f:
                    maps = f.read().lower()
                for mod in SUSPICIOUS_MODULES:
                    if mod in maps:
                        log_finding(pid, proc.name(), f"Loaded memory map contains '{mod}' (possible keyboard hook library)",
                                    severity="MEDIUM", exe=exe, cmdline=cmdline)
                        return
        elif platform.system() == "Windows":
            for dll in proc.memory_maps():
                path_lower = dll.path.lower()
                for mod in SUSPICIOUS_MODULES:
                    if mod in path_lower:
                        log_finding(pid, proc.name(), f"Loaded DLL '{dll.path}' matches '{mod}'",
                                    severity="MEDIUM", exe=exe, cmdline=cmdline)
                        return
    except (psutil.AccessDenied, psutil.NoSuchProcess, FileNotFoundError):
        pass

    # 4. Open files check — writing to .log / .keylog etc. files
    try:
        for f in proc.open_files():
            _, ext = os.path.splitext(f.path.lower())
            if ext in SUSPICIOUS_FILE_EXTENSIONS:
                log_finding(pid, proc.name(),
                            f"Writing to suspicious file '{f.path}' (extension: {ext})",
                            severity="MEDIUM", exe=exe, cmdline=cmdline)
                return
    except (psutil.AccessDenied, psutil.NoSuchProcess):
        pass


def scan_all_processes():
    """One-shot scan of all running processes."""
    print(bold(cyan("\n[*] Scanning all running processes...\n")))
    count = 0
    for proc in psutil.process_iter(['pid', 'name']):
        check_process(proc)
        count += 1
    print(green(f"[+] Scanned {count} processes."))
    return count


def check_suspicious_log_files():
    """Look for keylog files sitting in common directories."""
    print(bold(cyan("\n[*] Checking common directories for keylog files...\n")))
    found_files = []
    for d in COMMON_LOG_DIRS:
        if not os.path.isdir(d):
            continue
        try:
            for fname in os.listdir(d):
                _, ext = os.path.splitext(fname.lower())
                if ext in SUSPICIOUS_FILE_EXTENSIONS or "keylog" in fname.lower() or "keystroke" in fname.lower():
                    full = os.path.join(d, fname)
                    found_files.append(full)
                    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    entry = {
                        "timestamp": ts,
                        "pid": "FILE",
                        "name": fname,
                        "exe": full,
                        "cmdline": "N/A",
                        "reason": f"Suspicious keylog file found in {d}",
                        "severity": "MEDIUM",
                    }
                    findings.append(entry)
                    print(yellow(f"  [!] Suspicious file: {full}"))
        except PermissionError:
            pass
    if not found_files:
        print(green("  [+] No suspicious keylog files found."))


def realtime_monitor(interval=3, duration=30):
    """Continuously monitor new processes for keylogger activity."""
    print(bold(cyan(f"\n[*] Real-time monitoring started (interval={interval}s, duration={duration}s)\n")))
    known_pids = set(p.pid for p in psutil.process_iter())
    start = time.time()
    try:
        while time.time() - start < duration:
            time.sleep(interval)
            current_pids = set(p.pid for p in psutil.process_iter())
            new_pids = current_pids - known_pids
            if new_pids:
                print(cyan(f"  [~] {len(new_pids)} new process(es) detected — scanning..."))
                for pid in new_pids:
                    try:
                        proc = psutil.Process(pid)
                        check_process(proc)
                    except psutil.NoSuchProcess:
                        pass
            known_pids = current_pids
            elapsed = int(time.time() - start)
            remaining = duration - elapsed
            print(f"  [~] Monitoring... {elapsed}s elapsed | {remaining}s remaining", end="\r")
    except KeyboardInterrupt:
        print("\n  [!] Monitoring stopped by user.")
    print(green("\n[+] Real-time monitoring complete."))


# ─────────────────────────────────────────────
# REPORT GENERATOR
# ─────────────────────────────────────────────

def generate_report():
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = f"keylogger_report_{ts}.json"
    txt_path  = f"keylogger_report_{ts}.txt"

    # JSON report
    with open(json_path, "w") as f:
        json.dump({"scan_time": ts, "total_alerts": len(findings), "findings": findings}, f, indent=4)

    # Human-readable TXT report
    with open(txt_path, "w") as f:
        f.write("=" * 60 + "\n")
        f.write("       KEYLOGGER DETECTOR — SCAN REPORT\n")
        f.write("=" * 60 + "\n")
        f.write(f"  Scan Time : {ts}\n")
        f.write(f"  Platform  : {platform.system()} {platform.release()}\n")
        f.write(f"  Total Alerts : {len(findings)}\n")
        f.write("=" * 60 + "\n\n")
        if not findings:
            f.write("  No threats detected. System appears clean.\n")
        else:
            for i, entry in enumerate(findings, 1):
                f.write(f"  [{i}] {entry['severity']} ALERT\n")
                f.write(f"      Time    : {entry['timestamp']}\n")
                f.write(f"      PID     : {entry['pid']}\n")
                f.write(f"      Name    : {entry['name']}\n")
                f.write(f"      EXE     : {entry['exe']}\n")
                f.write(f"      Reason  : {entry['reason']}\n")
                f.write(f"      Cmdline : {entry['cmdline']}\n\n")
        f.write("=" * 60 + "\n")
        f.write("          End of Report\n")
        f.write("=" * 60 + "\n")

    print(bold(green(f"\n[+] Reports saved:")))
    print(f"    JSON : {json_path}")
    print(f"    TXT  : {txt_path}")
    return json_path, txt_path


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────

def banner():
    print(bold(cyan("""
╔══════════════════════════════════════════════════════╗
║        SIMPLE KEYLOGGER DETECTOR  v1.0               ║
║   Cyber Security | Process & Hook Monitor            ║
║   Platform : {}                               ║
╚══════════════════════════════════════════════════════╝
""".format(platform.system().ljust(7)))))


def main():
    parser = argparse.ArgumentParser(description="Simple Keylogger Detector")
    parser.add_argument("--scan",     action="store_true", help="One-shot process scan")
    parser.add_argument("--realtime", action="store_true", help="Real-time process monitoring")
    parser.add_argument("--report",   action="store_true", help="Save scan report to file")
    parser.add_argument("--duration", type=int, default=30, help="Real-time monitoring duration in seconds (default 30)")
    parser.add_argument("--interval", type=int, default=3,  help="Polling interval in seconds (default 3)")
    args = parser.parse_args()

    banner()

    if not args.scan and not args.realtime:
        print(yellow("[!] No mode selected. Use --scan or --realtime (or both)."))
        parser.print_help()
        sys.exit(0)

    if args.scan:
        scan_all_processes()
        check_suspicious_log_files()

    if args.realtime:
        realtime_monitor(interval=args.interval, duration=args.duration)

    # Summary
    print(bold("\n" + "─" * 54))
    print(bold(f"  SCAN COMPLETE — {len(findings)} alert(s) found"))
    print("─" * 54)
    if findings:
        high   = sum(1 for f in findings if f["severity"] == "HIGH")
        medium = sum(1 for f in findings if f["severity"] == "MEDIUM")
        print(red(  f"  HIGH   : {high}"))
        print(yellow(f"  MEDIUM : {medium}"))
    else:
        print(green("  No threats detected. System appears clean ✓"))
    print("─" * 54)

    if args.report or findings:
        generate_report()


if __name__ == "__main__":
    main()
