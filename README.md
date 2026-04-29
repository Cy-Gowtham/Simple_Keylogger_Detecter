# Simple Keylogger Detector

**Mini Project | Cyber Security | Python 3.x**

---

## Overview

A real-time keylogger detection tool that scans running processes,
inspects command-line arguments, checks loaded modules, and hunts
suspicious log files — then generates a full JSON + TXT report.

---

## Features

| Feature | Description |
|---|---|
| Process Scan | Checks all running processes against keylogger name signatures |
| Cmdline Analysis | Detects pynput, keyboard, on_press, SetWindowsHookEx etc. in cmdlines |
| Module/Map Check | Scans /proc/maps (Linux) or DLL lists (Windows) for hook libraries |
| Open File Check | Flags processes writing to `.log`, `.keylog`, `.kl` files |
| Log File Hunt | Searches common dirs for suspicious keylog files |
| Real-time Monitor | Polls for new processes every N seconds |
| Report Generation | Saves findings to JSON + human-readable TXT |

---

## Installation

```bash
pip install psutil
```

---

## Usage

```bash
# One-shot scan
python keylogger_detector.py --scan

# Scan and save report
python keylogger_detector.py --scan --report

# Real-time monitoring for 60 seconds
python keylogger_detector.py --realtime --duration 60

# Both scan + realtime
python keylogger_detector.py --scan --realtime --duration 30 --report
```

---

## Testing the Detector

Open **two terminals**:

**Terminal 1** — start the simulated (safe) fake keylogger:
```bash
python test_keylogger_sim.py
```

**Terminal 2** — run the detector:
```bash
python keylogger_detector.py --scan --report
```

The detector should flag `test_keylogger_sim.py` as suspicious.

---

## Output

- Console: color-coded alerts (RED = HIGH, YELLOW = MEDIUM)
- `keylogger_report_<timestamp>.json` — machine-readable log
- `keylogger_report_<timestamp>.txt`  — human-readable report

---

## File Structure

```
keylogger_detector/
├── keylogger_detector.py    # Main detector
├── test_keylogger_sim.py    # Safe test process (no real hooking)
├── requirements.txt
└── README.md
```

---

## Scope

| In Scope | Out of Scope |
|---|---|
| Software-based detection | Hardware keyloggers |
| Local process monitoring | Network-level logging |
| API hook scanning (cmdline/module) | Mobile / embedded platforms |

---

## Future Enhancements

- ML-based anomaly detection on process behavior
- Windows `SetWindowsHookEx` direct API inspection via ctypes
- GUI dashboard with Tkinter
- Cross-platform packaging (PyInstaller)
