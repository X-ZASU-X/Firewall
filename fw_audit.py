#!/usr/bin/env python3
"""fw_audit.py — iptables konfiguratsiyasini (iptables-save formati) statik audit qilish skripti.

Mustaqil ish: "Firewall va tarmoq xavfsizligi vositalari konfiguratsiyasini audit qilish"
Muallif: Zavqiyev Suxrob

Foydalanish:
    python3 fw_audit.py rules.v4 --wan eth0 --lan eth1 --dmz eth2 \
        --known 192.168.10.0/24,172.16.20.0/24
"""
import argparse
import ipaddress
import shlex

TERMINAL = {"ACCEPT", "DROP", "REJECT"}
PLAINTEXT = {21: "FTP", 23: "Telnet", 69: "TFTP", 161: "SNMP v1/v2c", 513: "rlogin"}
MGMT = {22: "SSH", 8080: "Web-boshqaruv", 8443: "Web-boshqaruv", 3389: "RDP"}
SENSITIVE = {3306: "MySQL", 1433: "MS SQL", 5432: "PostgreSQL", 3389: "RDP",
             445: "SMB", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch"}
WEIGHT = {"KRITIK": 15, "YUQORI": 8, "O'RTA": 4, "PAST": 1}
ORDER = ["KRITIK", "YUQORI", "O'RTA", "PAST"]
ANY_NET = ipaddress.ip_network("0.0.0.0/0")
SOURCES = {
    "NIST SP 800-41": "https://csrc.nist.gov/pubs/sp/800/41/r1/final",
    "CIS": "https://www.cisecurity.org/controls/v8-1",
    "PCI DSS": "https://www.pcisecuritystandards.org/document_library/",
    "ISO/IEC 27001": "https://www.iso.org/standard/27001",
}


class Rule:
    def __init__(self, chain, num, text, tokens):
        self.chain, self.num, self.text = chain, num, text
        self.in_if = self.out_if = self.proto = self.target = None
        self.src = self.dst = ANY_NET
        self.dports = None          # None = istalgan port
        self.ctstate = None         # None = istalgan holat
        self.rate_limited = False
        self.unsupported_match = False
        self.icmp_type = None
        i = 0
        while i < len(tokens):
            t = tokens[i]
            nxt = tokens[i + 1] if i + 1 < len(tokens) else None
            if t == "-i": self.in_if = nxt; i += 1
            elif t == "-o": self.out_if = nxt; i += 1
            elif t == "-s": self.src = ipaddress.ip_network(nxt, strict=False); i += 1
            elif t == "-d": self.dst = ipaddress.ip_network(nxt, strict=False); i += 1
            elif t == "-p": self.proto = nxt; i += 1
            elif t in ("--dport", "--destination-port"):
                self.dports = parse_ports(nxt); i += 1
            elif t == "--dports":
                self.dports = parse_ports(nxt); i += 1
            elif t == "--ctstate": self.ctstate = set(nxt.split(",")); i += 1
            elif t == "--icmp-type": self.icmp_type = nxt; i += 1
            elif t == "-m" and nxt in ("limit", "recent", "hashlimit"): self.rate_limited = True; i += 1
            elif t in ("--limit", "--limit-burst"): i += 1
            elif t == "-j": self.target = nxt; i += 1
            elif t == "!" or t.startswith("!"):
                # Negated selectors invert the match; this simple coverage model
                # cannot safely compare them.
                self.unsupported_match = True
            elif t.startswith("-") and t not in ("-m",):
                # Unknown selectors (owner, tcp-flags, ipset, etc.) must not be
                # treated as if the rule matched every packet.
                self.unsupported_match = True
            i += 1

    # Ushbu qoida "other" qoidaga tushadigan BARCHA paketlarni qamrab oladimi?
    def covers(self, other):
        if self.rate_limited or self.unsupported_match or other.unsupported_match:
            return False
        pairs = ((self.in_if, other.in_if), (self.out_if, other.out_if),
                 (self.proto, other.proto), (self.icmp_type, other.icmp_type))
        for a, b in pairs:             # None = "istalgan" (any)
            if a is not None and a != b:
                return False
        if not (other.src.subnet_of(self.src) and other.dst.subnet_of(self.dst)):
            return False
        if self.dports is not None:
            if other.dports is None or not other.dports <= self.dports:
                return False
        if self.ctstate is not None:
            if other.ctstate is None or not other.ctstate <= self.ctstate:
                return False
        return True

    @property
    def is_any_any(self):
        return (self.in_if is None and self.out_if is None and self.proto is None
                and self.src == ANY_NET and self.dst == ANY_NET and self.dports is None
                and self.ctstate is None and not self.rate_limited)

    @property
    def from_anywhere(self):
        return self.src == ANY_NET

    def ports(self):
        return sorted(self.dports) if self.dports else []


def parse(path):
    policies, rules, counters = {}, [], {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("*") or line == "COMMIT":
                continue
            if line.startswith(":"):
                name, pol = line[1:].split()[:2]
                policies[name] = pol
                continue
            if line.startswith("-A "):
                tokens = shlex.split(line)
                chain = tokens[1]
                counters[chain] = counters.get(chain, 0) + 1
                rules.append(Rule(chain, counters[chain], line, tokens[2:]))
    return policies, rules


def parse_ports(value):
    """Parse iptables single ports, comma lists, and inclusive ranges."""
    ports = set()
    for part in value.split(","):
        if ":" in part:
            start, end = part.split(":", 1)
            first, last = int(start or 1), int(end or 65535)
            if first > last:
                raise ValueError(f"Noto'g'ri port oralig'i: {part}")
            ports.update(range(first, last + 1))
        else:
            ports.add(int(part))
    if any(port < 1 or port > 65535 for port in ports):
        raise ValueError(f"Port 1–65535 oralig'ida bo'lishi kerak: {value}")
    return ports


def audit(path, wan, lan, dmz, known):
    policies, rules = parse(path)
    F = []

    def add(sev, rule, title, rec, ref):
        loc = f"{rule.chain} #{rule.num}" if rule else "Umumiy"
        F.append({"sev": sev, "loc": loc, "title": title, "rec": rec, "ref": ref})

    # C01 — standart siyosat
    for ch in ("INPUT", "FORWARD"):
        if policies.get(ch) == "ACCEPT":
            add("YUQORI", None, f"{ch} zanjirining standart siyosati ACCEPT (\"default allow\")",
                f"{ch} siyosatini DROP qiling va faqat kerakli trafikka ruxsat bering",
                "NIST SP 800-41; CIS 4.4/4.5")

    accept = [r for r in rules if r.target == "ACCEPT"]
    for r in accept:
        if r.unsupported_match:
            add("PAST", r, "Qoida qo'llaydigan ayrim match shartlari statik analizda qo'llanmaydi",
                "Ushbu qoidani iptables/nftables muhitida alohida tekshiring; parser uni umumiy qoida deb baholamaydi",
                "Statik tahlil cheklovi")
            continue
        p = r.ports()
        # C02 — any-any
        if r.is_any_any:
            add("KRITIK", r, "\"Any-any\" qoida: barcha trafikka cheklovsiz ruxsat",
                "Qoidani o'chiring, o'rniga aniq manba/manzil/port ko'rsatilgan qoidalar yozing",
                "PCI DSS 1.2.5; NIST SP 800-41")
            continue
        # C06 — DMZ -> LAN segmentatsiya buzilishi
        if r.chain == "FORWARD" and r.in_if == dmz and r.out_if == lan and r.dports is None:
            add("KRITIK", r, "DMZ dan ichki tarmoqqa (LAN) cheklovsiz kirish ruxsat etilgan",
                "DMZ→LAN trafigini taqiqlang; zarur bo'lsa faqat aniq xost va portga ruxsat bering",
                "ISO/IEC 27001 A.8.22; CIS 13.4")
            continue
        # C05 — maxfiy xizmatlar internetga ochiq
        exposed = [x for x in p if x in SENSITIVE]
        if exposed and r.from_anywhere and (r.in_if in (wan, None)):
            names = ", ".join(f"{x}/{SENSITIVE[x]}" for x in exposed)
            add("KRITIK", r, f"Maxfiy xizmat internetga ochiq: {names}",
                "Portni WAN tomondan yoping; kirishni VPN yoki ichki tarmoq bilan cheklang",
                "PCI DSS 1.3.1; CIS 12.2")
            continue
        # C03 — shifrlanmagan protokollar
        plain = [x for x in p if x in PLAINTEXT]
        if plain and r.from_anywhere:
            names = ", ".join(f"{x}/{PLAINTEXT[x]}" for x in plain)
            add("YUQORI", r, f"Shifrlanmagan protokolga istalgan manbadan ruxsat: {names}",
                "Telnet/FTP/SNMPv2c o'rniga SSH, SFTP, SNMPv3 dan foydalaning; manbani cheklang",
                "CIS 12.6; PCI DSS 1.2.6")
            continue
        # C04 — boshqaruv portlari istalgan manbadan
        mg = [x for x in p if x in MGMT]
        if mg and r.from_anywhere and r.chain == "INPUT":
            names = ", ".join(f"{x}/{MGMT[x]}" for x in mg)
            add("YUQORI", r, f"Boshqaruv xizmati istalgan manbadan ochiq: {names}",
                "Faqat administrator tarmog'i (masalan, LAN yoki VPN) manzillaridan ruxsat bering",
                "CIS 12.3; ISO/IEC 27001 A.8.20")
            continue
        # C07 — LAN dan cheklanmagan chiquvchi trafik
        if r.chain == "FORWARD" and r.in_if == lan and r.dports is None and r.proto is None:
            add("O'RTA", r, "Ichki tarmoqdan chiquvchi trafik cheklanmagan (egress filtering yo'q)",
                "Chiquvchi trafikni zarur portlar bilan cheklang (80/443, 53 va h.k.)",
                "NIST SP 800-41; CIS 13.4")
        # C12 — inventarda yo'q tarmoq
        if known and r.src != ANY_NET and not any(r.src.subnet_of(k) for k in known):
            add("PAST", r, f"Qoida inventarda yo'q tarmoqqa tegishli: {r.src}",
                "Biznes asoslanishini tekshiring; asossiz bo'lsa o'chiring",
                "PCI DSS 1.2.7")

    # C08/C09 — soyalangan va ortiqcha qoidalar
    for idx, r in enumerate(rules):
        if r.target not in TERMINAL:
            continue
        for prev in rules[:idx]:
            if prev.chain != r.chain or prev.target not in TERMINAL:
                continue
            if prev.covers(r):
                if prev.target == r.target:
                    add("PAST", r, f"Ortiqcha (redundant) qoida — {prev.chain} #{prev.num} uni to'liq qamrab oladi",
                        "Qoidani o'chirib, qoidalar bazasini soddalashtiring", "PCI DSS 1.2.7")
                else:
                    add("O'RTA", r, f"Soyalangan (shadowed) qoida — {prev.chain} #{prev.num} sababli hech qachon ishlamaydi",
                        "Qoidalar tartibini o'zgartiring yoki keraksizini o'chiring", "NIST SP 800-41")
                break

    # C10 — jurnal yuritish
    if not any(r.target == "LOG" for r in rules):
        add("O'RTA", None, "Hech bir qoida LOG qilmaydi — rad etilgan trafik qayd etilmaydi",
            "Rad etiladigan trafik uchun LOG qoidalarini qo'shing va SIEM ga yuboring",
            "PCI DSS 10.2; CIS 8.2")
    # C11 — INVALID holat
    if not any(r.ctstate == {"INVALID"} and r.target == "DROP" for r in rules):
        add("PAST", None, "INVALID holatdagi paketlar alohida tashlab yuborilmaydi",
            "Zanjir boshiga '-m conntrack --ctstate INVALID -j DROP' qo'shing", "CIS Benchmark (Linux)")

    F.sort(key=lambda x: ORDER.index(x["sev"]))
    return policies, rules, F


def report(path, policies, rules, F):
    counts = {s: sum(1 for f in F if f["sev"] == s) for s in ORDER}
    score = max(0, 100 - sum(WEIGHT[s] * c for s, c in counts.items()))
    print(f"Fayl: {path}")
    print("Standart siyosat: " + ", ".join(f"{k}={v}" for k, v in policies.items()))
    print(f"Qoidalar soni: {len(rules)}")
    print("-" * 78)
    if not F:
        print("Avtomatik tekshiruvlar bo'yicha kamchilik aniqlanmadi.")
    for i, f in enumerate(F, 1):
        print(f"[{i:02d}] {f['sev']:<7} {f['loc']:<12} {f['title']}")
        print(f"     Tavsiya: {f['rec']}")
        print(f"     Asos:    {f['ref']}")
        links = [url for name, url in SOURCES.items() if name in f["ref"]]
        for url in links:
            print(f"     Manba:   {url}")
    print("-" * 78)
    print("Jami: " + ", ".join(f"{s}={counts[s]}" for s in ORDER) + f"  |  Xavfsizlik bali: {score}/100")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="iptables konfiguratsiyasi auditi")
    ap.add_argument("file")
    ap.add_argument("--wan", default="eth0")
    ap.add_argument("--lan", default="eth1")
    ap.add_argument("--dmz", default="eth2")
    ap.add_argument("--known", default="", help="vergul bilan ajratilgan ma'lum tarmoqlar")
    ap.add_argument("--sources", action="store_true", help="audit mezonlarida foydalanilgan manbalar ro'yxati")
    a = ap.parse_args()
    if a.sources:
        print("Audit manbalari (havolani ochib manba matnini ko'ring):")
        for name, url in SOURCES.items():
            print(f"- {name}: {url}")
        raise SystemExit(0)
    try:
        known = [ipaddress.ip_network(k) for k in a.known.split(",") if k]
        report(a.file, *audit(a.file, a.wan, a.lan, a.dmz, known))
    except (OSError, ValueError, IndexError) as exc:
        ap.error(str(exc))
