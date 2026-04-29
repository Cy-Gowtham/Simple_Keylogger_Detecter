"""
test_keylogger_sim.py
=====================
A SAFE, NON-FUNCTIONAL simulation script used ONLY to test the detector.
It does NOT capture any keystrokes. It simply has suspicious keywords
in its command-line arguments so the detector can flag it.

Run in terminal 1:
    python test_keylogger_sim.py

Run in terminal 2:
    python keylogger_detector.py --scan --report
"""
import time
import sys

print("[SIM] Fake keylogger process running (safe test only — no real hooking).")
print("[SIM] This process exists only to be detected by keylogger_detector.py")
print("[SIM] Press Ctrl+C to stop.")

# keyword 'pynput' and 'on_press' are in sys.argv so cmdline scan picks it up
# (In reality we just sleep — no actual hooking happens)
sys.argv = ["test_keylogger_sim.py", "--pynput", "--on_press"]

try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    print("\n[SIM] Stopped.")
