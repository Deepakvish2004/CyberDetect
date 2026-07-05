import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import threading

from core.log_reader import read_log_file
from core.evidence import get_file_information
from gui.investigation import InvestigationWindow
import customtkinter as ctk


def select_log_file(window, status_label, progress_bar, progress_text, scan_button):
    file_path = filedialog.askopenfilename(
        title="Select Windows Event Log File",
        filetypes=[
            ("Windows Event Log Files", "*.evtx"),
            ("All Files", "*.*")
        ]
    )

    if not file_path:
        return

    scan_button.configure(
    
    text="🔍 Scanning...",
    fg_color="#17DB79",  
    text_color="#000DFF" 
)
    status_label.config(text="Analyzing evidence file...")

    progress_bar["value"] = 0
    progress_bar.pack(pady=12)

    progress_text.config(text="0%")
    progress_text.pack()

    thread = threading.Thread(
        target=run_scan,
        args=(file_path, window, status_label, progress_bar, progress_text, scan_button),
        daemon=True
    )
    thread.start()


def run_scan(file_path, window, status_label, progress_bar, progress_text, scan_button):
    def update_progress(progress, current, total):
        progress_bar.after(
            0,
            lambda: update_progress_ui(progress, current, total, progress_bar, progress_text)
        )

    result = read_log_file(file_path, progress_callback=update_progress)
    evidence = get_file_information(file_path)

    window.after(
        0,
        lambda: scan_complete(
            result, evidence, window, status_label, progress_bar, progress_text, scan_button
        )
    )


def update_progress_ui(progress, current, total, progress_bar, progress_text):
    progress_bar["value"] = progress
    progress_text.config(text=f"{progress}%  |  {current}/{total} records scanned")


def scan_complete(result, evidence, window, status_label, progress_bar, progress_text, scan_button):
    progress_bar.pack_forget()
    progress_text.pack_forget()
    scan_button.configure(state="normal", text="📂  Load EVTX Evidence")

    if result["status"] != "success":
        status_label.config(text="Ready")
        messagebox.showerror("Error", result["message"])
        return

    status_label.config(text="Scan complete. Opening investigation report...")
    InvestigationWindow(result, evidence)
    window.withdraw()


def start_app():
    window = tk.Tk()
    window.title("CyberDetect - Windows Log Analyzer")
    window.geometry("900x560")
    window.configure(bg="#0F172A")

    main_card = tk.Frame(window, bg="#111827", padx=40, pady=35)
    main_card.place(relx=0.5,rely=0.5,anchor="center",width=650,height=500)

    title = tk.Label(
        main_card,
        text="CyberDetect",
        font=("Segoe UI", 34, "bold"),
        fg="#F8FAFC",
        bg="#111827"
    )
    title.pack(pady=(5, 8))

    subtitle = tk.Label(
        main_card,
        text="Digital Forensics Investigation Suite",
        font=("Segoe UI", 14),
        fg="#CBD5E1",
        bg="#111827"
    )
    subtitle.pack()

    description = tk.Label(
        main_card,
        text="Analyze Windows EVTX logs, verify evidence integrity, and generate forensic reports.",
        font=("Segoe UI", 10),
        fg="#94A3B8",
        bg="#111827",
        wraplength=520
    )
    description.pack(pady=(14, 30))

    scan_button = ctk.CTkButton(
        main_card,
        text="📂  Load EVTX Evidence",
        font=("Segoe UI", 15, "bold"),
        width=300,
        height=55,
        corner_radius=28,
        fg_color="#17DB79",
        hover_color="#0FAE61",
        text_color="white"
)
    scan_button.pack(pady=10)

    status_label = tk.Label(
        main_card,
        text="Ready",
        font=("Segoe UI", 11),
        fg="#38BDF8",
        bg="#111827"
    )
    status_label.pack(pady=(22, 8))

    progress_bar = ttk.Progressbar(
        main_card,
        mode="determinate",
        length=420,
        maximum=100
    )
    progress_bar.pack(pady=10)
    progress_bar.pack_forget()

    progress_text = tk.Label(
        main_card,
        text="",
        font=("Segoe UI", 10),
        fg="#18EF15",
        bg="#111827"
    )
    progress_text.pack()
    progress_text.pack_forget()

    footer = tk.Label(
        window,
        text="CyberDetect v1.0  •  EVTX Analysis  •  SHA-256 Evidence Verification",
        font=("Segoe UI", 9),
        fg="#64748B",
        bg="#0F172A"
    )
    footer.pack(side="bottom", pady=12)

    scan_button.configure(
    command=lambda: select_log_file(
        window,
        status_label,
        progress_bar,
        progress_text,
        scan_button
    )
)

    window.mainloop()