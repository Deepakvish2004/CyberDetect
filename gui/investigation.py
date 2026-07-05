import tkinter as tk

from tkinter import ttk, messagebox, filedialog

from core.report_generator import generate_pdf_report as create_pdf_report


class InvestigationWindow:
    def __init__(self, result, evidence):
        self.result = result
        self.evidence = evidence

        self.window = tk.Toplevel()
        self.window.title("CyberDetect - Investigation Report")
        self.window.geometry("1200x700")
        self.window.state("zoomed")

        self.build_ui()

    def build_ui(self):
        header = tk.Frame(
            self.window,
            bg="#F4F6F8",
            height=70
        )
        header.pack(fill="x", pady=10)

        tk.Label(
            header,
            text="🛡 CyberDetect",
            font=("Segoe UI", 26, "bold"),
            bg="#F4F6F8",
            fg="#2C3E50"
        ).pack(pady=(10,0))

        tk.Label(
            header,
            text="Digital Forensics Investigation Suite",
            font=("Segoe UI", 11),
            bg="#F4F6F8",
            fg="#7F8C8D"
        ).pack(pady=(0,10))

        body = tk.Frame(self.window)
        body.pack(fill="both", expand=True)

        sidebar = tk.Frame(
                body,
                width=230,
                bg="#273746"
            )
        sidebar.pack(side="left", fill="y")

        self.add_sidebar_button(sidebar, "Summary", self.show_summary)
        self.add_sidebar_button(sidebar, "Failed Logins", self.show_failed_logins)
        self.add_sidebar_button(sidebar, "Timeline", self.show_timeline)
        self.add_sidebar_button(sidebar, "Evidence", self.show_evidence)
        self.add_sidebar_button(sidebar, "Reports", self.show_reports)

        self.content = tk.Frame(
                body,
                bg="#F8F9FA"
            )
        self.content.pack(side="left", fill="both", expand=True)

        self.show_summary()

    def add_sidebar_button(self, parent, text, command):

        tk.Button(
            parent,
            text=text,
            command=command,
            width=22,
            height=2,

            bg="#34495E",
            fg="white",

            activebackground="#1ABC9C",
            activeforeground="white",

            relief="flat",
            bd=0,

            font=("Segoe UI",11,"bold"),

            cursor="hand2"

        ).pack(
            pady=8,
            padx=10
        )

    def clear_content(self):
        for widget in self.content.winfo_children():
            widget.destroy()

    def calculate_risk(self):
        if self.result["failed_logins"] >= 10 or self.result["account_lockouts"] > 0:
            return "HIGH"
        elif self.result["failed_logins"] >= 3:
            return "MEDIUM"
        return "LOW"

    def show_summary(self):
        self.clear_content()

        tk.Label(
            self.content,
            text="Investigation Summary",
            font=("Arial", 22, "bold"),
            bg="white"
        ).pack(pady=30)

        cards = tk.Frame(self.content, bg="white")
        cards.pack()

        self.card(cards, "Total Events", self.result["total_records"], 0, 0)
        self.card(cards, "Successful Logins", self.result["successful_logins"], 0, 1)
        self.card(cards, "Failed Logins", self.result["failed_logins"], 0, 2)
        self.card(cards, "Logoffs", self.result["logoffs"], 1, 0)
        self.card(cards, "Account Lockouts", self.result["account_lockouts"], 1, 1)
        self.card(cards, "Risk Level", self.calculate_risk(), 1, 2)

    def show_failed_logins(self):
        self.clear_content()

        tk.Label(
            self.content,
            text="Failed Login Investigation",
            font=("Arial", 22, "bold"),
            bg="white"
        ).pack(pady=20)

        columns = ("time", "username", "ip_address", "logon_type", "reason")

        table = ttk.Treeview(
            self.content,
            columns=columns,
            show="headings",
            height=18
        )

        table.heading("time", text="Time")
        table.heading("username", text="Username")
        table.heading("ip_address", text="IP Address")
        table.heading("logon_type", text="Logon Type")
        table.heading("reason", text="Reason")

        table.column("time", width=250)
        table.column("username", width=150)
        table.column("ip_address", width=200)
        table.column("logon_type", width=200)
        table.column("reason", width=300)

        for item in self.result["failed_login_details"]:
            table.insert(
                "",
                "end",
                values=(
                    item["time"],
                    item["username"],
                    item["ip_address"],
                    item["logon_type"],
                    item["reason"]
                )
            )

        table.pack(fill="both", expand=True, padx=30, pady=20)

    def show_timeline(self):
        self.clear_content()

        tk.Label(
            self.content,
            text="Timeline Analysis",
            font=("Arial", 22, "bold"),
            bg="white"
        ).pack(pady=20)

        columns = ("time", "event_id", "activity", "username", "computer")

        table = ttk.Treeview(
            self.content,
            columns=columns,
            show="headings",
            height=20
        )

        table.heading("time", text="Time")
        table.heading("event_id", text="Event ID")
        table.heading("activity", text="Activity")
        table.heading("username", text="Username")
        table.heading("computer", text="Computer")

        table.column("time", width=250)
        table.column("event_id", width=100)
        table.column("activity", width=220)
        table.column("username", width=180)
        table.column("computer", width=220)

        for item in reversed(self.result["timeline_events"][-500:]):
            table.insert(
                "",
                "end",
                values=(
                    item["time"],
                    item["event_id"],
                    item["activity"],
                    item["username"],
                    item["computer"]
                )
            )

        table.pack(fill="both", expand=True, padx=30, pady=20)

    def show_reports(self):
        self.clear_content()

        tk.Label(
            self.content,
            text="Reports",
            font=("Arial", 22, "bold"),
            bg="white"
        ).pack(pady=20)

        tk.Label(
            self.content,
            text="Generate forensic investigation reports from analyzed EVTX logs.",
            font=("Arial", 12),
            bg="white"
        ).pack(pady=10)

        tk.Button(
            self.content,
            text="Generate PDF Report",
            font=("Arial", 13),
            width=25,
            command=self.generate_pdf_report
        ).pack(pady=20)

    def generate_pdf_report(self):
        file_path = filedialog.asksaveasfilename(
            defaultextension=".pdf",
            filetypes=[
            ("PDF Files", "*.pdf")
            ],
            title="Save Investigation Report As"
        )

        if not file_path:
            return

        try:
            create_pdf_report(self.result, self.evidence, file_path)
            messagebox.showinfo(
                "Report Generated",
                f"PDF report saved successfully:\n{file_path}"
            )
        except Exception as e:
            messagebox.showerror("Error", str(e))




    def card(self, parent, title, value, row, col):
        frame = tk.Frame(
            parent,
            relief="solid",
            bd=1,
            padx=30,
            pady=20,
            width=230,
            height=130,
            bg="white"
        )

        frame.grid(row=row, column=col, padx=25, pady=25)
        frame.grid_propagate(False)

        tk.Label(
            frame,
            text=title,
            font=("Arial", 12),
            bg="white"
        ).pack()

        tk.Label(
            frame,
            text=value,
            font=("Arial", 24, "bold"),
            bg="white"
        ).pack(pady=12)

        

    

    def show_evidence(self):
        self.clear_content()

        tk.Label(
            self.content,
            text="Evidence Information",
            font=("Arial", 22, "bold"),
            bg="white"
        ).pack(pady=20)

        info = [
            ("File Name", self.evidence["file_name"]),
            ("File Size", f"{self.evidence['file_size']} MB"),
            ("SHA-256", self.evidence["sha256"])
        ]

        for title, value in info:
            frame = tk.Frame(self.content, bg="white")
            frame.pack(anchor="w", padx=30, pady=10)

            tk.Label(
                frame,
                text=f"{title}:",
                font=("Arial", 12, "bold"),
                bg="white"
            ).pack(anchor="w")

            tk.Label(
                frame,
                text=value,
                font=("Consolas", 11),
                bg="white",
                wraplength=900,
                justify="left"
            ).pack(anchor="w")