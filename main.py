import tkinter as tk
import psutil
import os
import platform
import random
from datetime import datetime, timedelta

# ---------------- DETECTION DATA ---------------- #

suspicious_keywords = [
    "keylogger", "logger", "hook", "keyboard", "spy", "capture"
]

suspicious_file_names = [
    "keylog.txt", "keys.txt", "keyboard.log", "userlog.txt"
]

suspicious_content_words = [
    "username", "password", "login", "keystroke",
    "key pressed", "typed", "keyboard input",
    "email", "user:"
]

suspicious_extensions = [
    ".txt", ".log", ".dat"
]

matrix_chars = "01ABCDEFGHIJKLMNOPQRSTUVWXYZ#$%&@"

# ---------------- MATRIX ANIMATION ---------------- #

def animate_matrix():

    canvas.delete("matrix")

    width = window.winfo_width()
    height = window.winfo_height()

    for i in range(120):

        x = random.randint(0, max(width, 1))
        y = random.randint(0, max(height, 1))

        char = random.choice(matrix_chars)

        canvas.create_text(
            x,
            y,
            text=char,
            fill="#12343b",
            font=("Consolas", random.randint(9, 17), "bold"),
            tags="matrix"
        )

    window.after(250, animate_matrix)

# ---------------- READ FILE ---------------- #

def read_file_content(file_path):

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as file:
            return file.read(3000).lower()

    except:
        return ""

# ---------------- SCAN SYSTEM ---------------- #

def scan_system():

    result_text.delete(1.0, tk.END)

    found = False
    detection_count = 0

    current_time = datetime.now().strftime("%d-%m-%Y %H:%M:%S")

    recent_limit = datetime.now() - timedelta(days=2)

    result_text.insert(
        tk.END,
        "====================================================\n"
    )

    result_text.insert(
        tk.END,
        "          SIMPLE KEYLOGGER DETECTOR ACTIVE\n"
    )

    result_text.insert(
        tk.END,
        "====================================================\n\n"
    )

    result_text.insert(
        tk.END,
        f"[+] Scan Time      : {current_time}\n"
    )

    result_text.insert(
        tk.END,
        f"[+] Operating Sys  : {platform.system()} {platform.release()}\n"
    )

    result_text.insert(
        tk.END,
        f"[+] Processor      : {platform.processor()}\n\n"
    )

    result_text.insert(
        tk.END,
        "[AI] Cyber Analysis Engine Started...\n"
    )

    result_text.insert(
        tk.END,
        "[AI] Checking suspicious process and file behavior...\n\n"
    )

    # ---------------- PROCESS SCAN ---------------- #

    result_text.insert(
        tk.END,
        "[*] Scanning running processes...\n\n"
    )

    for process in psutil.process_iter(['pid', 'name']):

        try:

            process_name = process.info['name'].lower()

            for keyword in suspicious_keywords:

                if keyword in process_name:

                    found = True
                    detection_count += 1

                    result_text.insert(
                        tk.END,
                        "[!] SUSPICIOUS PROCESS DETECTED\n"
                    )

                    result_text.insert(
                        tk.END,
                        f"    Process Name : {process.info['name']}\n"
                    )

                    result_text.insert(
                        tk.END,
                        f"    PID          : {process.info['pid']}\n"
                    )

                    result_text.insert(
                        tk.END,
                        "    Threat Type  : Keyboard Monitoring Pattern\n"
                    )

                    result_text.insert(
                        tk.END,
                        "    Risk Level   : HIGH\n\n"
                    )

                    break

        except:
            pass

    # ---------------- FILE SCAN ---------------- #

    result_text.insert(
        tk.END,
        "[*] Scanning files and folders...\n\n"
    )

    scan_paths = [
        os.path.expanduser("~/Desktop"),
        os.path.expanduser("~/Documents"),
        os.path.expanduser("~/Downloads"),
        os.path.expanduser("~/OneDrive/Desktop"),
        os.path.expanduser("~/OneDrive/Documents"),
        os.path.expanduser("~/OneDrive/Downloads"),
        "D:/demo"
    ]

    for path in scan_paths:

        result_text.insert(
            tk.END,
            f"[+] Checking Path : {path}\n"
        )

        if os.path.exists(path):

            for root, dirs, files in os.walk(path):

                for file in files:

                    full_path = os.path.join(root, file)

                    lower_file = file.lower().strip()

                    extension = os.path.splitext(lower_file)[1]

                    file_detected = False

                    detection_reason = ""

                    # Name-based detection

                    if lower_file in suspicious_file_names:

                        file_detected = True

                        detection_reason = "Suspicious file name pattern"

                    # Content-based detection

                    elif extension in suspicious_extensions:

                        content = read_file_content(full_path)

                        for word in suspicious_content_words:

                            if word in content:

                                file_detected = True

                                detection_reason = (
                                    f"Sensitive content found : {word}"
                                )

                                break

                        try:

                            modified_time = datetime.fromtimestamp(
                                os.path.getmtime(full_path)
                            )

                            file_size = os.path.getsize(full_path)

                            if (
                                not file_detected
                                and modified_time >= recent_limit
                                and file_size < 1024 * 200
                            ):

                                sensitive_count = 0

                                for word in suspicious_content_words:

                                    if word in content:
                                        sensitive_count += 1

                                if sensitive_count >= 2:

                                    file_detected = True

                                    detection_reason = (
                                        "Recently modified sensitive file"
                                    )

                        except:
                            pass

                    # Final Detection

                    if file_detected:

                        found = True
                        detection_count += 1

                        result_text.insert(
                            tk.END,
                            "\n[!] SUSPICIOUS FILE DETECTED\n"
                        )

                        result_text.insert(
                            tk.END,
                            f"    File Name    : {file}\n"
                        )

                        result_text.insert(
                            tk.END,
                            f"    Location     : {full_path}\n"
                        )

                        result_text.insert(
                            tk.END,
                            f"    Reason       : {detection_reason}\n"
                        )

                        result_text.insert(
                            tk.END,
                            "    Saved Data   : Possible keystrokes/login data\n"
                        )

                        result_text.insert(
                            tk.END,
                            "    Risk Level   : HIGH\n\n"
                        )

    # ---------------- FINAL SUMMARY ---------------- #

    result_text.insert(
        tk.END,
        "====================================================\n"
    )

    result_text.insert(
        tk.END,
        "                  AI ANALYSIS SUMMARY\n"
    )

    result_text.insert(
        tk.END,
        "====================================================\n\n"
    )

    if found:

        result_text.insert(
            tk.END,
            f"[AI] Threat Count       : {detection_count}\n"
        )

        result_text.insert(
            tk.END,
            "[AI] Risk Prediction    : HIGH\n"
        )

        result_text.insert(
            tk.END,
            "[AI] System Condition   : Suspicious activity found\n"
        )

        result_text.insert(
            tk.END,
            "[AI] Detection Method   : Name + Content + Behavior\n"
        )

        result_text.insert(
            tk.END,
            "[AI] Recommendation     : Check detected files/processes\n\n"
        )

        result_text.insert(
            tk.END,
            "[!] SYSTEM STATUS : WARNING\n"
        )

    else:

        result_text.insert(
            tk.END,
            "[AI] Threat Count       : 0\n"
        )

        result_text.insert(
            tk.END,
            "[AI] Risk Prediction    : LOW\n"
        )

        result_text.insert(
            tk.END,
            "[AI] System Condition   : No suspicious pattern found\n"
        )

        result_text.insert(
            tk.END,
            "[AI] Detection Method   : Name + Content + Behavior\n\n"
        )

        result_text.insert(
            tk.END,
            "[+] SYSTEM STATUS : SAFE\n"
        )

# ---------------- GUI ---------------- #

window = tk.Tk()

window.title("Simple Keylogger Detector")

window.geometry("1000x650")

window.configure(bg="#020617")

canvas = tk.Canvas(
    window,
    bg="#020617",
    highlightthickness=0
)

canvas.place(x=0, y=0, relwidth=1, relheight=1)

main_panel = tk.Frame(
    window,
    bg="#0f172a",
    bd=2,
    relief="ridge"
)

main_panel.place(
    relx=0.5,
    rely=0.5,
    anchor="center",
    width=900,
    height=580
)

title_label = tk.Label(
    main_panel,
    text="SIMPLE KEYLOGGER DETECTOR",
    font=("Consolas", 25, "bold"),
    bg="#0f172a",
    fg="#38bdf8"
)

title_label.pack(pady=(18, 5))

subtitle = tk.Label(
    main_panel,
    text="CYBER SECURITY MONITORING SYSTEM",
    font=("Consolas", 12, "bold"),
    bg="#0f172a",
    fg="#67e8f9"
)

subtitle.pack()

scan_button = tk.Button(
    main_panel,
    text="▶ START SCAN",
    font=("Consolas", 15, "bold"),
    bg="#38bdf8",
    fg="#0f172a",
    activebackground="#67e8f9",
    activeforeground="#0f172a",
    padx=25,
    pady=8,
    borderwidth=0,
    command=scan_system
)

scan_button.pack(pady=18)

frame = tk.Frame(
    main_panel,
    bg="#38bdf8",
    bd=2
)

frame.pack(pady=5)

scrollbar = tk.Scrollbar(frame)

result_text = tk.Text(
    frame,
    height=23,
    width=105,
    font=("Consolas", 10, "bold"),
    bg="#020617",
    fg="#e2e8f0",
    insertbackground="#38bdf8",
    yscrollcommand=scrollbar.set,
    borderwidth=0
)

scrollbar.config(command=result_text.yview)

scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

result_text.pack(side=tk.LEFT)

footer = tk.Label(
    main_panel,
    text="Mini Project - Keylogger Detection System | AI Secure Scan",
    font=("Consolas", 10, "bold"),
    bg="#0f172a",
    fg="#67e8f9"
)

footer.pack(pady=12)

animate_matrix()

window.mainloop()