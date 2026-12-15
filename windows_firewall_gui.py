"""Windows Firewall audit uchun sodda Tkinter interfeys."""
import json
import ipaddress
import os
import subprocess
import threading
import tkinter as tk
import socket
import webbrowser
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk


ROOT = Path(__file__).resolve().parent
SCRIPT = ROOT / "audit_windows_firewall.ps1"
SEVERITY_COLORS = {"KRITIK": "#ffd9d9", "YUQORI": "#ffe8cc", "O'RTA": "#fff5cc", "PAST": "#e5f2ff"}
AUDIT_BASIS = [
    ("Windows firewall profillari, kiruvchi standart siyosat", "Faollik va DefaultInboundAction tekshiriladi.", "Microsoft Learn — Firewall rules", "https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules"),
    ("Bloklangan trafik jurnali", "Har profil uchun LogBlocked qiymati tekshiriladi.", "Microsoft Learn — Configure Windows Firewall logging", "https://learn.microsoft.com/en-us/windows/security/threat-protection/windows-firewall/configure-the-windows-firewall-log"),
    ("Keng ruxsatlar va xavfli xizmat portlari", "Istalgan masofaviy manbaga ochilgan inbound allow qoidalaridagi portlar evristik ro'yxat bilan solishtiriladi.", "NIST SP 800-41 Rev. 1", "https://csrc.nist.gov/pubs/sp/800/41/r1/final"),
    ("Qoidalarni toraytirish va konfiguratsiya", "Xavfsiz konfiguratsiya va eng kam zarur ruxsat tamoyillari asos qilib olingan.", "CIS Controls v8.1 — rasmiy sahifa", "https://www.cisecurity.org/controls/v8-1"),
    ("Tarmoq xavfsizligi nazoratlari", "Trafikni nazorat qilish va ruxsatlarni asoslash bo'yicha umumiy yo'nalish.", "PCI Security Standards Council — hujjatlar kutubxonasi", "https://www.pcisecuritystandards.org/document_library/"),
    ("DMZ/LAN segmentatsiyasi", "Tarmoqlarni ajratish va ruxsatsiz lateral harakat xavfini kamaytirish mezoni.", "ISO/IEC 27001:2022 — rasmiy standart sahifasi (to'liq matn litsenziyali)", "https://www.iso.org/standard/27001"),
    ("Defender holati va imzolar sanasi", "Get-MpComputerStatus qaytargan RealTimeProtectionEnabled va AntivirusSignatureLastUpdated qiymatlari.", "Microsoft Learn — Get-MpComputerStatus", "https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus"),
    ("Mahalliy huquqiy kontekst", "Qonun umumiy kiberxavfsizlik kontekstini beradi; ushbu dasturdagi texnik mezonlarning bevosita checklisti emas.", "O'zbekiston Respublikasi O'RQ-764 — Kiberxavfsizlik to'g'risida", "https://lex.uz/uz/docs/-5960604"),
    ("Windows firewall profil qiymatlari", "Get-NetFirewallProfile orqali faol profil va sozlamalar o'qiladi.", "Microsoft Learn — Get-NetFirewallProfile", "https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallprofile"),
    ("BitLocker", "Tizim diskidagi ProtectionStatus Get-BitLockerVolume orqali tekshiriladi.", "Microsoft Learn — BitLocker operations guide", "https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/operations-guide"),
    ("Secure Boot", "UEFI mavjud bo'lsa Confirm-SecureBootUEFI natijasi tekshiriladi.", "Microsoft Learn — Confirm-SecureBootUEFI", "https://learn.microsoft.com/en-us/powershell/module/secureboot/confirm-securebootuefi"),
    ("SMB1", "Get-SmbServerConfiguration natijasidagi EnableSMB1Protocol tekshiriladi.", "Microsoft Learn — SMBv1 holatini aniqlash va boshqarish", "https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3"),
    ("UAC", "EnableLUA registr qiymati bor va yo'qligi, hamda qiymati tekshiriladi.", "Microsoft Learn — UAC settings and configuration", "https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration"),
]


class FirewallAuditApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Windows Firewall — konfiguratsiya auditi")
        self.geometry("1000x640")
        self.minsize(760, 460)
        self.report = None
        self.network_results = []
        self.probe_button = None
        self._build_ui()

    def _build_ui(self):
        self.configure(bg="#f3f5f8")
        header = ttk.Frame(self, padding=(18, 16))
        header.pack(fill="x")
        ttk.Label(header, text="Firewall konfiguratsiyasi auditi", font=("Segoe UI", 18, "bold")).pack(anchor="w")
        ttk.Label(header, text="Windows Defender Firewall sozlamalarini tekshiradi; qoidalarni o'zgartirmaydi.").pack(anchor="w", pady=(4, 0))

        actions = ttk.Frame(self, padding=(18, 0, 18, 12))
        actions.pack(fill="x")
        self.scan_button = ttk.Button(actions, text="Auditni boshlash", command=self.run_audit)
        self.scan_button.pack(side="left")
        self.save_button = ttk.Button(actions, text="Hisobotni saqlash", command=self.save_report, state="disabled")
        self.save_button.pack(side="left", padx=8)
        self.status = tk.StringVar(value="Audit boshlash uchun tugmani bosing.")
        ttk.Label(actions, textvariable=self.status).pack(side="left", padx=12)

        summary = ttk.LabelFrame(self, text="Natija", padding=10)
        summary.pack(fill="x", padx=18, pady=(0, 10))
        self.score = tk.StringVar(value="Xavfsizlik bali: —")
        self.host = tk.StringVar(value="Kompyuter: —")
        self.profiles = tk.StringVar(value="Faol profillar: —")
        self.findings_summary = tk.StringVar(value="Topilmalar darajasi: —")
        ttk.Label(summary, textvariable=self.score, font=("Segoe UI", 12, "bold")).grid(row=0, column=0, sticky="w", padx=(0, 28))
        ttk.Label(summary, textvariable=self.host).grid(row=0, column=1, sticky="w", padx=(0, 28))
        ttk.Label(summary, textvariable=self.profiles).grid(row=1, column=0, columnspan=2, sticky="w", pady=(6, 0))
        ttk.Label(summary, textvariable=self.findings_summary).grid(row=2, column=0, columnspan=2, sticky="w", pady=(4, 0))

        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True, padx=18, pady=(0, 10))
        findings_frame = ttk.Frame(self.tabs, padding=6)
        listeners_frame = ttk.Frame(self.tabs, padding=6)
        checks_frame = ttk.Frame(self.tabs, padding=6)
        network_frame = ttk.Frame(self.tabs, padding=10)
        basis_frame = ttk.Frame(self.tabs, padding=8)
        self.tabs.add(findings_frame, text="Audit topilmalari")
        self.tabs.add(listeners_frame, text="Tinglayotgan portlar")
        self.tabs.add(checks_frame, text="Xavfsizlik sozlamalari")
        self.tabs.add(network_frame, text="Tarmoqdan ulanish sinovi")
        self.tabs.add(basis_frame, text="Audit asoslari")
        self.table = ttk.Treeview(findings_frame, columns=("severity", "finding", "recommendation", "basis"), show="headings")
        self.table.heading("severity", text="Daraja")
        self.table.heading("finding", text="Aniqlangan holat")
        self.table.heading("recommendation", text="Tavsiya")
        self.table.heading("basis", text="Audit asosi")
        self.table.column("severity", width=95, stretch=False, anchor="center")
        self.table.column("finding", width=390)
        self.table.column("recommendation", width=420)
        self.table.column("basis", width=260)
        for severity, color in SEVERITY_COLORS.items():
            self.table.tag_configure(severity, background=color)
        scroll = ttk.Scrollbar(findings_frame, orient="vertical", command=self.table.yview)
        hscroll = ttk.Scrollbar(findings_frame, orient="horizontal", command=self.table.xview)
        self.table.configure(yscrollcommand=scroll.set, xscrollcommand=hscroll.set)
        self.table.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        hscroll.pack(side="bottom", fill="x")
        self.listener_table = ttk.Treeview(listeners_frame, columns=("protocol", "address", "port", "process", "pid"), show="headings")
        for key, title, width in (("protocol", "Protokol", 90), ("address", "Lokal manzil", 220), ("port", "Port", 90), ("process", "Jarayon", 220), ("pid", "PID", 90)):
            self.listener_table.heading(key, text=title)
            self.listener_table.column(key, width=width)
        self.listener_table.pack(fill="both", expand=True)
        self.check_table = ttk.Treeview(checks_frame, columns=("check", "value", "status"), show="headings")
        for key, title, width in (("check", "Tekshiruv", 320), ("value", "Qiymat", 300), ("status", "Holat", 150)):
            self.check_table.heading(key, text=title)
            self.check_table.column(key, width=width)
        self.check_table.pack(fill="both", expand=True)
        ttk.Label(basis_frame, text="Mezon va manbani tanlab ikki marta bosing — rasmiy manba brauzerda ochiladi. Standartlar bu yerda to'liq ko'chirilmagan; ochiq va litsenziya bilan cheklangan manbalar farqlanadi.", wraplength=900).pack(fill="x", pady=(0, 8))
        self.basis_table = ttk.Treeview(basis_frame, columns=("criterion", "implementation", "source"), show="headings")
        for key, title, width in (("criterion", "Audit mezoni", 250), ("implementation", "Dasturda qanday tekshiriladi", 430), ("source", "Manba", 330)):
            self.basis_table.heading(key, text=title)
            self.basis_table.column(key, width=width)
        for criterion, implementation, source, url in AUDIT_BASIS:
            iid = self.basis_table.insert("", "end", values=(criterion, implementation, source))
            self.basis_table.set(iid, "source", source)
            self._basis_urls = getattr(self, "_basis_urls", {})
            self._basis_urls[iid] = url
        self.basis_table.bind("<Double-1>", self._open_basis_source)
        basis_scroll = ttk.Scrollbar(basis_frame, orient="vertical", command=self.basis_table.yview)
        self.basis_table.configure(yscrollcommand=basis_scroll.set)
        self.basis_table.pack(side="left", fill="both", expand=True)
        basis_scroll.pack(side="right", fill="y")
        ttk.Label(network_frame, text="Masofaviy kompyuter IP manzili:").grid(row=0, column=0, sticky="w", pady=5)
        self.target_ip = tk.StringVar()
        ttk.Entry(network_frame, textvariable=self.target_ip, width=28).grid(row=0, column=1, sticky="w", padx=8)
        ttk.Label(network_frame, text="TCP portlar (vergul bilan, masalan 22,80,443):").grid(row=1, column=0, sticky="w", pady=5)
        self.target_ports = tk.StringVar()
        ttk.Entry(network_frame, textvariable=self.target_ports, width=40).grid(row=1, column=1, sticky="w", padx=8)
        self.probe_button = ttk.Button(network_frame, text="Ulanishni tekshirish", command=self.probe_network)
        self.probe_button.grid(row=2, column=1, sticky="w", padx=8, pady=8)
        self.network_note = tk.StringVar(value="Bu sinov hozirgi kompyuterdan ko'rsatilgan IP va TCP portlarga ulanishni tekshiradi.")
        ttk.Label(network_frame, textvariable=self.network_note, wraplength=780).grid(row=3, column=0, columnspan=2, sticky="w", pady=8)
        self.network_table = ttk.Treeview(network_frame, columns=("port", "result"), show="headings", height=10)
        self.network_table.heading("port", text="TCP port")
        self.network_table.heading("result", text="Ulanish natijasi")
        self.network_table.column("port", width=110)
        self.network_table.column("result", width=520)
        self.network_table.grid(row=4, column=0, columnspan=2, sticky="nsew", pady=8)
        network_frame.rowconfigure(4, weight=1)
        network_frame.columnconfigure(1, weight=1)

    def run_audit(self):
        if not SCRIPT.exists():
            messagebox.showerror("Fayl topilmadi", f"Audit skripti topilmadi:\n{SCRIPT}")
            return
        self.scan_button.configure(state="disabled")
        self.save_button.configure(state="disabled")
        self.status.set("Firewall sozlamalari tekshirilmoqda…")
        threading.Thread(target=self._audit_worker, daemon=True).start()

    def _audit_worker(self):
        command = ["powershell.exe", "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPT)]
        try:
            result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90)
            if result.returncode:
                raise RuntimeError(result.stderr.strip() or result.stdout.strip() or "PowerShell audit xatolik bilan tugadi.")
            report = json.loads(result.stdout.lstrip("\ufeff"))
            self.after(0, self._show_report, report)
        except Exception as exc:
            self.after(0, self._show_error, str(exc))

    def _show_report(self, report):
        self.report = report
        for row in self.table.get_children():
            self.table.delete(row)
        findings = report.get("Findings") or []
        if isinstance(findings, dict):
            findings = [findings]
        for finding in findings:
            severity = finding.get("Severity", "")
            self.table.insert("", "end", values=(severity, finding.get("Finding", ""), finding.get("Recommendation", ""), finding.get("Basis", "")), tags=(severity,))
        self._fill_table(self.listener_table, report.get("Listeners"), ("Protocol", "LocalAddress", "LocalPort", "Process", "PID"))
        self._fill_table(self.check_table, report.get("SecurityChecks"), ("Check", "Value", "Status"))
        counts = report.get("FindingCountsBySeverity") or {}
        severity_summary = ", ".join(f"{key}: {counts.get(key, 0)}" for key in ("KRITIK", "YUQORI", "O'RTA", "PAST"))
        self.score.set(f"Xavfsizlik bali: {report.get('SecurityScore', '—')}/100  •  Qoidalar bo'yicha topilmalar: {len(findings)}")
        self.findings_summary.set("Topilmalar darajasi: " + (severity_summary or "mavjud emas"))
        self.host.set(f"Kompyuter: {report.get('Host', '—')}")
        active = report.get("EnabledProfiles") or []
        if isinstance(active, str):
            active = [active]
        self.profiles.set("Faol profillar: " + (", ".join(active) if active else "yo'q"))
        self.status.set("Audit yakunlandi: " + str(report.get("AuditedAt", "")))
        self.scan_button.configure(state="normal")
        self.save_button.configure(state="normal")

    @staticmethod
    def _fill_table(table, rows, keys):
        for item in table.get_children():
            table.delete(item)
        if isinstance(rows, dict):
            rows = [rows]
        for row in rows or []:
            table.insert("", "end", values=tuple(row.get(key, "") for key in keys))

    def probe_network(self):
        host = self.target_ip.get().strip()
        if not host:
            messagebox.showinfo("IP kerak", "Tekshiriladigan kompyuterning IP manzilini kiriting.")
            return
        try:
            ipaddress.ip_address(host)
        except ValueError:
            messagebox.showerror("IP noto'g'ri", "IPv4 yoki IPv6 manzilini kiriting.")
            return
        raw = self.target_ports.get().strip()
        if not raw and self.report:
            listener_rows = self.report.get("Listeners", [])
            if isinstance(listener_rows, dict):
                listener_rows = [listener_rows]
            raw = ",".join(str(row.get("LocalPort")) for row in listener_rows if row.get("Protocol") == "TCP")
        try:
            ports = sorted({int(port.strip()) for port in raw.split(",") if port.strip()})
            if not ports or any(port < 1 or port > 65535 for port in ports) or len(ports) > 256:
                raise ValueError
        except ValueError:
            messagebox.showerror("Portlar noto'g'ri", "1–65535 oralig'idagi ko'pi bilan 256 ta TCP portni vergul bilan kiriting.")
            return
        self.probe_button.configure(state="disabled")
        self.network_note.set("TCP portlar tekshirilmoqda…")
        threading.Thread(target=self._probe_worker, args=(host, ports), daemon=True).start()

    def _probe_worker(self, host, ports):
        results = []
        for port in ports:
            try:
                with socket.create_connection((host, port), timeout=1.5):
                    result = "OCHIQ — TCP ulanish muvaffaqiyatli"
            except (ConnectionRefusedError, TimeoutError, OSError) as exc:
                result = "Ulanmadi — yopiq yoki tarmoq/firewall to'sdi"
            results.append((port, result))
        self.after(0, self._show_probe, host, results)

    def _show_probe(self, host, results):
        for row in self.network_table.get_children():
            self.network_table.delete(row)
        for result in results:
            self.network_table.insert("", "end", values=result)
        self.network_note.set(f"Sinov manbasi: ushbu kompyuter. Maqsad: {host}. Ulanmaslik sababini (yopiq port, firewall yoki marshrut) faqat bu sinov ajratib bera olmaydi.")
        self.probe_button.configure(state="normal")

    def _show_error(self, error):
        self.status.set("Audit bajarilmadi.")
        self.scan_button.configure(state="normal")
        messagebox.showerror("Audit xatosi", error + "\n\nAdministrator huquqida ishga tushirib ko'ring.")

    def _open_basis_source(self, event):
        row = self.basis_table.identify_row(event.y)
        if row and row in self._basis_urls:
            webbrowser.open(self._basis_urls[row])

    def save_report(self):
        if not self.report:
            return
        default = ROOT / "natijalar" / ("windows_audit_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".json")
        path = filedialog.asksaveasfilename(title="Audit hisobotini saqlash", initialdir=str(default.parent), initialfile=default.name, defaultextension=".json", filetypes=[("JSON hisobot", "*.json"), ("Barcha fayllar", "*.*")])
        if not path:
            return
        try:
            Path(path).write_text(json.dumps(self.report, ensure_ascii=False, indent=2), encoding="utf-8")
            self.status.set(f"Hisobot saqlandi: {os.path.basename(path)}")
        except OSError as exc:
            messagebox.showerror("Saqlash xatosi", str(exc))


if __name__ == "__main__":
    FirewallAuditApp().mainloop()
