import json
import threading
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox, ttk

import customtkinter as ctk

from vulnerability_scanner import VulnerabilityScanner

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

# ── palette ──────────────────────────────────────────────────────────────────
BG        = "#0f1117"
SURFACE   = "#1a1d27"
BORDER    = "#2a2d3a"
ACCENT    = "#4f8ef7"
ACCENT_HV = "#3a72d8"
DANGER    = "#e05252"
DANGER_HV = "#c43c3c"
SUCCESS   = "#4caf7d"
TEXT      = "#e2e4ed"
MUTED     = "#6b7080"
FONT      = "Inter"


class VulnerabilityScannerGUI:
    def __init__(self):
        self.root = ctk.CTk()
        self.root.title("VulnScan")
        self.root.geometry("1100x720")
        self.root.minsize(900, 600)
        self.root.configure(fg_color=BG)

        self.scan_thread = None
        self.scan_results = {}
        self.is_scanning  = False

        self._build_ui()

    # ── top-level layout ──────────────────────────────────────────────────────

    def _build_ui(self):
        self.root.grid_rowconfigure(1, weight=1)
        self.root.grid_columnconfigure(0, weight=1)

        self._build_header()
        self._build_body()
        self._build_statusbar()

    # ── header ────────────────────────────────────────────────────────────────

    def _build_header(self):
        bar = ctk.CTkFrame(self.root, fg_color=SURFACE, corner_radius=0, height=56)
        bar.grid(row=0, column=0, sticky="ew")
        bar.grid_propagate(False)
        bar.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            bar, text="  VulnScan",
            font=ctk.CTkFont(family=FONT, size=18, weight="bold"),
            text_color=TEXT
        ).grid(row=0, column=0, padx=20, pady=0, sticky="w")

        ctk.CTkLabel(
            bar, text="Penetration Testing Tool",
            font=ctk.CTkFont(family=FONT, size=12),
            text_color=MUTED
        ).grid(row=0, column=1, padx=0, pady=0, sticky="w")

    # ── body (left config + right tabs) ──────────────────────────────────────

    def _build_body(self):
        body = ctk.CTkFrame(self.root, fg_color=BG, corner_radius=0)
        body.grid(row=1, column=0, sticky="nsew")
        body.grid_rowconfigure(0, weight=1)
        body.grid_columnconfigure(1, weight=1)

        self._build_config(body)
        self._build_results(body)

    # ── config panel ──────────────────────────────────────────────────────────

    def _build_config(self, parent):
        panel = ctk.CTkFrame(parent, fg_color=SURFACE, corner_radius=12, width=280)
        panel.grid(row=0, column=0, sticky="nsew", padx=(12, 6), pady=12)
        panel.grid_propagate(False)
        panel.grid_columnconfigure(0, weight=1)

        row = 0

        # section label helper
        def section(text, r):
            ctk.CTkLabel(
                panel, text=text,
                font=ctk.CTkFont(family=FONT, size=10, weight="bold"),
                text_color=MUTED, anchor="w"
            ).grid(row=r, column=0, sticky="ew", padx=18, pady=(16, 4))

        def label(text, r):
            ctk.CTkLabel(
                panel, text=text,
                font=ctk.CTkFont(family=FONT, size=12),
                text_color=TEXT, anchor="w"
            ).grid(row=r, column=0, sticky="w", padx=18, pady=(0, 2))

        # ── Target ────────────────────────────────────────
        section("TARGET", row); row += 1
        label("IP address or domain", row); row += 1
        self.target_entry = ctk.CTkEntry(
            panel, placeholder_text="e.g. 192.168.1.1",
            height=34, font=ctk.CTkFont(family=FONT, size=12),
            fg_color=BORDER, border_color=BORDER, text_color=TEXT,
            placeholder_text_color=MUTED
        )
        self.target_entry.grid(row=row, column=0, sticky="ew", padx=18, pady=(0, 4))
        row += 1

        # ── Ports ─────────────────────────────────────────
        section("PORTS", row); row += 1
        label("Range", row); row += 1
        self.port_entry = ctk.CTkEntry(
            panel, height=34,
            font=ctk.CTkFont(family=FONT, size=12),
            fg_color=BORDER, border_color=BORDER, text_color=TEXT
        )
        self.port_entry.insert(0, "1-1000")
        self.port_entry.grid(row=row, column=0, sticky="ew", padx=18, pady=(0, 4))
        row += 1

        # ── Options ───────────────────────────────────────
        section("SCAN TYPES", row); row += 1

        self.http_var = ctk.BooleanVar(value=True)
        self.ssl_var  = ctk.BooleanVar(value=True)
        self.dir_var  = ctk.BooleanVar(value=True)

        for text, var in [("HTTP vulnerabilities", self.http_var),
                           ("SSL / TLS", self.ssl_var),
                           ("Directory bruteforce", self.dir_var)]:
            ctk.CTkCheckBox(
                panel, text=text, variable=var,
                font=ctk.CTkFont(family=FONT, size=12),
                text_color=TEXT, fg_color=ACCENT, hover_color=ACCENT_HV,
                checkmark_color="#ffffff", border_color=BORDER
            ).grid(row=row, column=0, sticky="w", padx=18, pady=2)
            row += 1

        # ── Advanced ──────────────────────────────────────
        section("ADVANCED", row); row += 1

        adv = ctk.CTkFrame(panel, fg_color="transparent")
        adv.grid(row=row, column=0, sticky="ew", padx=18)
        adv.grid_columnconfigure(0, weight=1)
        adv.grid_columnconfigure(1, weight=1)
        row += 1

        for col, (lbl, default) in enumerate([("Threads", "50"), ("Timeout (s)", "3")]):
            ctk.CTkLabel(adv, text=lbl,
                         font=ctk.CTkFont(family=FONT, size=11),
                         text_color=MUTED).grid(row=0, column=col, sticky="w", pady=(0, 2))
            e = ctk.CTkEntry(adv, height=30,
                             font=ctk.CTkFont(family=FONT, size=12),
                             fg_color=BORDER, border_color=BORDER, text_color=TEXT)
            e.insert(0, default)
            e.grid(row=1, column=col, sticky="ew", padx=(0, 6) if col == 0 else 0)
            if col == 0:
                self.threads_entry = e
            else:
                self.timeout_entry = e

        # ── Buttons ───────────────────────────────────────
        btn_frame = ctk.CTkFrame(panel, fg_color="transparent")
        btn_frame.grid(row=row, column=0, sticky="ew", padx=18, pady=(20, 6))
        btn_frame.grid_columnconfigure(0, weight=1)
        btn_frame.grid_columnconfigure(1, weight=1)
        row += 1

        self.scan_button = ctk.CTkButton(
            btn_frame, text="Scan",
            command=self.start_scan, height=36,
            font=ctk.CTkFont(family=FONT, size=13, weight="bold"),
            fg_color=ACCENT, hover_color=ACCENT_HV, corner_radius=8
        )
        self.scan_button.grid(row=0, column=0, sticky="ew", padx=(0, 4))

        self.stop_button = ctk.CTkButton(
            btn_frame, text="Stop",
            command=self.stop_scan, height=36,
            font=ctk.CTkFont(family=FONT, size=13, weight="bold"),
            fg_color=DANGER, hover_color=DANGER_HV, corner_radius=8,
            state="disabled"
        )
        self.stop_button.grid(row=0, column=1, sticky="ew", padx=(4, 0))

        self.export_button = ctk.CTkButton(
            panel, text="Export JSON",
            command=self.export_results, height=34,
            font=ctk.CTkFont(family=FONT, size=12),
            fg_color=BORDER, hover_color="#3a3d4a", corner_radius=8,
            state="disabled", text_color=TEXT
        )
        self.export_button.grid(row=row, column=0, sticky="ew", padx=18, pady=(0, 18))

    # ── results panel ─────────────────────────────────────────────────────────

    def _build_results(self, parent):
        panel = ctk.CTkFrame(parent, fg_color=SURFACE, corner_radius=12)
        panel.grid(row=0, column=1, sticky="nsew", padx=(6, 12), pady=12)
        panel.grid_rowconfigure(0, weight=1)
        panel.grid_columnconfigure(0, weight=1)

        # ttk notebook style
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Flat.TNotebook",        background=SURFACE, borderwidth=0)
        style.configure("Flat.TNotebook.Tab",    background=SURFACE, foreground=MUTED,
                         font=(FONT, 11), padding=[16, 8], borderwidth=0)
        style.map("Flat.TNotebook.Tab",
                  background=[("selected", BG)],
                  foreground=[("selected", TEXT)])
        style.configure("Flat.TFrame", background=BG)
        style.configure("Flat.Treeview",
                         background=BG, fieldbackground=BG,
                         foreground=TEXT, rowheight=26,
                         font=(FONT, 11), borderwidth=0)
        style.configure("Flat.Treeview.Heading",
                         background=SURFACE, foreground=MUTED,
                         font=(FONT, 10, "bold"), borderwidth=0)
        style.map("Flat.Treeview", background=[("selected", ACCENT)])

        self.notebook = ttk.Notebook(panel, style="Flat.TNotebook")
        self.notebook.grid(row=0, column=0, sticky="nsew", padx=4, pady=4)

        self._tab_summary()
        self._tab_ports()
        self._tab_vulns()
        self._tab_dirs()
        self._tab_logs()
        self._tab_group()

    # ── individual tabs ───────────────────────────────────────────────────────

    def _make_tab(self, title):
        f = ttk.Frame(self.notebook, style="Flat.TFrame")
        self.notebook.add(f, text=f"  {title}  ")
        return f

    def _scrolled_text(self, parent, fg="#e2e4ed", font_size=11):
        frame = tk.Frame(parent, bg=BG)
        frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        txt = tk.Text(frame, wrap=tk.WORD, bg=BG, fg=fg,
                      font=(FONT, font_size), relief="flat",
                      padx=12, pady=10, insertbackground=TEXT,
                      selectbackground=ACCENT)
        sb = ttk.Scrollbar(frame, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        txt.pack(side="left", fill=tk.BOTH, expand=True)
        return txt

    def _scrolled_tree(self, parent, columns):
        frame = tk.Frame(parent, bg=BG)
        frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        tree = ttk.Treeview(frame, columns=columns, show="headings",
                             style="Flat.Treeview")
        for col in columns:
            tree.heading(col, text=col)
            w = 280 if col in ("Description", "Path") else 130
            tree.column(col, width=w, anchor="w" if col in ("Description", "Path") else "center")
        sb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        tree.pack(side="left", fill=tk.BOTH, expand=True)
        return tree

    def _tab_summary(self):
        f = self._make_tab("Summary")
        self.summary_text = self._scrolled_text(f)
        self.summary_text.insert("1.0", "Run a scan to see results here.\n")
        self.summary_text.configure(state="disabled")

    def _tab_ports(self):
        f = self._make_tab("Ports")
        self.ports_tree = self._scrolled_tree(f, ("Port", "Service", "State"))

    def _tab_vulns(self):
        f = self._make_tab("Vulnerabilities")
        self.vuln_tree = self._scrolled_tree(f, ("Severity", "Type", "Description", "Port"))

    def _tab_dirs(self):
        f = self._make_tab("Directories")
        self.dir_tree = self._scrolled_tree(f, ("Path", "Status", "Size (bytes)"))

    def _tab_logs(self):
        f = self._make_tab("Logs")
        self.logs_text = self._scrolled_text(f, fg="#6fcf97", font_size=10)

    def _tab_group(self):
        f = self._make_tab("Group Members")

        container = tk.Frame(f, bg=BG)
        container.pack(fill=tk.BOTH, expand=True, padx=24, pady=20)

        tk.Label(container, text="Group Members",
                 bg=BG, fg=TEXT,
                 font=(FONT, 15, "bold")).pack(anchor="w", pady=(0, 4))
        tk.Label(container, text="Add the names of your team members below.",
                 bg=BG, fg=MUTED,
                 font=(FONT, 11)).pack(anchor="w", pady=(0, 16))

        # member list display
        list_frame = tk.Frame(container, bg=SURFACE, bd=0)
        list_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 16))

        self.member_listbox = tk.Listbox(
            list_frame, bg=SURFACE, fg=TEXT,
            font=(FONT, 12), relief="flat", bd=0,
            selectbackground=ACCENT, selectforeground="#fff",
            activestyle="none", highlightthickness=0
        )
        lb_sb = ttk.Scrollbar(list_frame, orient="vertical",
                               command=self.member_listbox.yview)
        self.member_listbox.configure(yscrollcommand=lb_sb.set)
        lb_sb.pack(side="right", fill="y")
        self.member_listbox.pack(side="left", fill=tk.BOTH, expand=True, padx=8, pady=8)

        # pre-load group members
        default_members = [
            "Henok Eyayalem",
            "Isam Ahmed",
            "Abenezer Tilye",
            "Feven Lendu",
            "Biruk Amanuel",
            "Owlabu Tolesa",
        ]
        for name in default_members:
            idx = self.member_listbox.size() + 1
            self.member_listbox.insert(tk.END, f"  {idx}.  {name}")

    # ── status bar ────────────────────────────────────────────────────────────

    def _build_statusbar(self):
        bar = ctk.CTkFrame(self.root, fg_color=SURFACE, corner_radius=0, height=36)
        bar.grid(row=2, column=0, sticky="ew")
        bar.grid_propagate(False)
        bar.grid_columnconfigure(0, weight=1)

        self.status_label = ctk.CTkLabel(
            bar, text="Ready",
            font=ctk.CTkFont(family=FONT, size=11),
            text_color=MUTED, anchor="w"
        )
        self.status_label.grid(row=0, column=0, sticky="w", padx=16)

        self.progress_bar = ctk.CTkProgressBar(bar, width=160, height=6,
                                                fg_color=BORDER,
                                                progress_color=ACCENT)
        self.progress_bar.grid(row=0, column=1, padx=16)
        self.progress_bar.set(0)

    # ── logging ───────────────────────────────────────────────────────────────

    def log_message(self, message, level="INFO"):
        ts = datetime.now().strftime("%H:%M:%S")
        line = f"[{ts}] [{level}]  {message}\n"
        self.logs_text.configure(state="normal")
        self.logs_text.insert(tk.END, line)
        self.logs_text.see(tk.END)
        self.logs_text.configure(state="disabled")
        if level in ("SUCCESS", "VULN", "ERROR"):
            self.status_label.configure(text=message[:70])

    # ── scan control ──────────────────────────────────────────────────────────

    def start_scan(self):
        target = self.target_entry.get().strip()
        if not target:
            messagebox.showerror("Missing target", "Enter an IP address or domain.")
            return
        if self.is_scanning:
            return

        port_input = self.port_entry.get().strip()
        try:
            if "-" in port_input:
                s, e = map(int, port_input.split("-"))
                port_range = range(s, e + 1)
            elif "," in port_input:
                port_range = [int(p.strip()) for p in port_input.split(",")]
            else:
                port_range = [int(port_input)]
        except ValueError:
            messagebox.showerror("Invalid ports", "Use format: 1-1000 or 80,443,22")
            return

        try:
            threads = int(self.threads_entry.get() or "50")
            timeout = int(self.timeout_entry.get() or "3")
        except ValueError:
            messagebox.showerror("Invalid value", "Threads and timeout must be integers.")
            return

        self._clear_results()
        self.is_scanning = True
        self.scan_button.configure(state="disabled")
        self.stop_button.configure(state="normal")
        self.status_label.configure(text=f"Scanning {target}…")
        self.progress_bar.set(0)

        self.scan_thread = threading.Thread(
            target=self._run_scan,
            args=(target, port_range, threads, timeout),
            daemon=True
        )
        self.scan_thread.start()

    def _run_scan(self, target, port_range, threads, timeout):
        try:
            self.root.after(0, lambda: self.log_message(f"Starting scan → {target}", "INFO"))
            scanner = VulnerabilityScanner(target, threads, timeout)

            def gui_log(msg, level="INFO"):
                self.root.after(0, lambda: self.log_message(msg, level))
            scanner.log = gui_log

            self.root.after(0, lambda: self.progress_bar.set(0.15))
            open_ports = scanner.scan_ports(port_range)

            self.root.after(0, lambda: self.progress_bar.set(0.4))
            http_vulns = []
            if self.http_var.get():
                for p in open_ports:
                    if p["service"] in ("HTTP", "HTTP-Alt"):
                        http_vulns.extend(scanner.http_scan(p["port"]))

            self.root.after(0, lambda: self.progress_bar.set(0.6))
            ssl_vulns = []
            if self.ssl_var.get():
                for p in open_ports:
                    if p["service"] == "HTTPS":
                        ssl_vulns.extend(scanner.ssl_scan(p["port"]))

            self.root.after(0, lambda: self.progress_bar.set(0.8))
            found_dirs = []
            if self.dir_var.get():
                for p in open_ports:
                    if p["service"] in ("HTTP", "HTTP-Alt"):
                        found_dirs.extend(scanner.directory_bruteforce(p["port"]))

            all_vulns = http_vulns + ssl_vulns
            self.scan_results = {
                "target":          target,
                "open_ports":      open_ports,
                "vulnerabilities": all_vulns,
                "directories":     found_dirs,
                "scan_time":       datetime.now().isoformat(),
            }

            self.root.after(0, self._display_results)
            self.root.after(0, lambda: self.progress_bar.set(1.0))
            self.root.after(0, lambda: self.log_message("Scan complete.", "SUCCESS"))

        except Exception as ex:
            self.root.after(0, lambda: self.log_message(f"Error: {ex}", "ERROR"))
        finally:
            self.root.after(0, self._scan_finished)

    def stop_scan(self):
        self.log_message("Scan stopped by user.", "WARNING")
        self._scan_finished()

    def _scan_finished(self):
        self.is_scanning = False
        self.scan_button.configure(state="normal")
        self.stop_button.configure(state="disabled")
        self.progress_bar.set(0)
        self.status_label.configure(text="Ready")

    # ── display helpers ───────────────────────────────────────────────────────

    def _display_results(self):
        r = self.scan_results

        # summary
        lines = [
            f"Target       : {r['target']}",
            f"Scan time    : {r['scan_time']}",
            f"Open ports   : {len(r['open_ports'])}",
            f"Vulns found  : {len(r['vulnerabilities'])}",
            f"Dirs found   : {len(r['directories'])}",
            "",
            "── Open Ports " + "─" * 36,
        ]
        for p in r["open_ports"]:
            lines.append(f"  {p['port']}/tcp   {p['service']}")
        lines += ["", "── Vulnerabilities " + "─" * 31]
        if r["vulnerabilities"]:
            for v in r["vulnerabilities"]:
                lines.append(f"  [{v['severity']}]  {v['type']}")
                lines.append(f"      {v['description']}")
        else:
            lines.append("  None found.")
        lines += ["", "── Directories " + "─" * 35]
        if r["directories"]:
            for d in r["directories"]:
                lines.append(f"  {d['path']}  ({d['status_code']})")
        else:
            lines.append("  None found.")

        self.summary_text.configure(state="normal")
        self.summary_text.delete("1.0", tk.END)
        self.summary_text.insert("1.0", "\n".join(lines))
        self.summary_text.configure(state="disabled")

        # ports tree
        for row in self.ports_tree.get_children():
            self.ports_tree.delete(row)
        for p in r["open_ports"]:
            self.ports_tree.insert("", "end", values=(p["port"], p["service"], p["state"]))

        # vulns tree
        for row in self.vuln_tree.get_children():
            self.vuln_tree.delete(row)
        for v in r["vulnerabilities"]:
            self.vuln_tree.insert("", "end",
                values=(v["severity"], v["type"], v["description"], v.get("port", "—")))

        # dirs tree
        for row in self.dir_tree.get_children():
            self.dir_tree.delete(row)
        for d in r["directories"]:
            self.dir_tree.insert("", "end",
                values=(d["path"], d["status_code"], d["size"]))

        self.export_button.configure(state="normal")

    def _clear_results(self):
        self.summary_text.configure(state="normal")
        self.summary_text.delete("1.0", tk.END)
        self.summary_text.configure(state="disabled")
        for tree in (self.ports_tree, self.vuln_tree, self.dir_tree):
            for row in tree.get_children():
                tree.delete(row)
        self.scan_results = {}
        self.export_button.configure(state="disabled")

    # ── export ────────────────────────────────────────────────────────────────

    def export_results(self):
        if not self.scan_results:
            messagebox.showwarning("Nothing to export", "Run a scan first.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON", "*.json"), ("All files", "*.*")],
            title="Save results"
        )
        if path:
            with open(path, "w") as f:
                json.dump(self.scan_results, f, indent=2)
            self.log_message(f"Exported → {path}", "SUCCESS")

    # ── run ───────────────────────────────────────────────────────────────────

    def run(self):
        self.root.mainloop()


def main():
    app = VulnerabilityScannerGUI()
    app.run()


if __name__ == "__main__":
    main()
