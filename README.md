# Firewall va tarmoq xavfsizligi konfiguratsiyasini audit qilish

Loyiha Windows kompyuteridagi muhim xavfsizlik holatlarini grafik interfeys orqali tekshiradi. Audit faqat ma'lumotlarni o'qiydi va firewall qoidalarini o'zgartirmaydi.

## Windows'da ishga tushirish

1. Python 3 o'rnatilgan bo'lsin (Tkinter bilan).
2. `Ochish.bat` faylini ikki marta bosing. Yoki PowerShell'da loyiha papkasiga o'tib:

   ```powershell
   py -3 windows_firewall_gui.py
   ```

3. Oynada **Auditni boshlash** tugmasini bosing.
4. **Audit topilmalari**, **Tinglayotgan portlar** va **Xavfsizlik sozlamalari** oynalarini ko'ring. Tekshiruvga firewall profillari, kiruvchi trafik siyosati va jurnali, Defender holati/virus bazasi, UAC, RDP, BitLocker, Secure Boot, SMB1 va lokal TCP/UDP listenerlar kiradi. Ba'zi tekshiruvlar Windows nashri yoki qurilma imkoniyatiga qarab "tekshirilmedi" deb chiqishi mumkin.
5. Tarmoqdagi boshqa kompyuterdan xizmatga TCP ulanishni sinash uchun **Tarmoqdan ulanish sinovi** oynasiga tekshiriladigan kompyuter IP manzilini va portlarni yozib, **Ulanishni tekshirish** tugmasini bosing. Bu sinovni auditor dasturi boshqa kompyuterda ishlayotgan paytda bajaring. Bo'sh port maydoni qolsa, auditda topilgan tinglayotgan TCP portlardan foydalanadi.
6. **Hisobotni saqlash** JSON hisobotini saqlaydi.

Firewall profillari, jarayon nomlari va himoya holatini to'liqroq o'qish uchun ilovani administrator sifatida ishga tushirish tavsiya qilinadi.

Defender boshqa antivirus sabab passive rejimda bo'lsa, bu holat Defender o'chirilgan deb belgilanmaydi. Defender real-time holati va imzo sanasi alohida tekshiriladi; imzo sanasi topilmasa, faqat shu tekshiruv `TEKSHIRILMADI` bo'ladi. Ball har bir darajadagi topilmalar soni bilan oshib-cheksiz tushib ketmasligi uchun daraja bo'yicha chegaralangan jarimadan hisoblanadi; batafsil topilmalar soni alohida ko'rsatiladi.

## PowerShell auditi

Grafik oynasiz ham ishlatish mumkin:

```powershell
.\audit_windows_firewall.ps1
.\audit_windows_firewall.ps1 -OutputPath .\natijalar\windows_audit.json
```

## Linux laboratoriyasi va statik audit

Linux hostda `iproute2`, `iptables-restore`, Python 3 va root huquqi kerak. `sudo ./lab_setup.sh` izolyatsiyalangan WAN/LAN/DMZ namespace, test listenerlari va ataylab zaif `rules_before.v4` firewall konfiguratsiyasini yaratadi. Bu konfiguratsiya faqat laboratoriya namespace ichida qo'llanadi. Skript `fw`, `wan`, `lan`, `dmz` nomli mavjud namespace topsa, to'xtaydi va ularni o'chirmaydi. Faqat ushbu loyiha uchun yaratilgan namespace ekanini tekshirgandan keyin ularni `sudo ip netns del fw` (qolgan nomlar uchun ham takrorlang) bilan qo'lda tozalang.

iptables qoidalarini faqat matn sifatida tahlil qilish:

```sh
python3 fw_audit.py rules_before.v4 --wan eth0 --lan eth1 --dmz eth2 \
  --known 192.168.10.0/24,172.16.20.0/24
python3 fw_audit.py rules_after.v4 --wan eth0 --lan eth1 --dmz eth2 \
  --known 192.168.10.0/24,172.16.20.0/24
```

Bu buyruq host firewallini o'zgartirmaydi. Parser IPv4 qoidalarining cheklangan qismini tushunadi; tanimagan match shartlari bo'lgan qoidalarni alohida tekshirish kerak. Natija jonli tarmoqda qoidani qo'llab ko'rish o'rnini bosmaydi.

## Audit nimalarni tekshiradi?

Tarmoq sinovidagi **OCHIQ** natija ko'rsatilgan manzildan TCP ulanish muvaffaqiyatli bo'lganini anglatadi. **Ulanmadi** esa port yopiq, firewall to'sgan yoki tarmoq yo'li yo'q bo'lishi mumkinligini bildiradi; bitta sinov bu sabablarni farqlamaydi. Sinov joriy kompyuterdan chiqadi. Internetdan ko'rinishini bilish uchun internetdagi alohida tizimdan tekshirish va router/NAT qoidalarini ham hisobga olish kerak. UDP xizmatlariga TCP ulanish sinovi tatbiq etilmaydi.

Audit Windows xavfsizligining barcha parametrlarini qamramaydi; domain GPO, uchinchi tomon antivirus, yangilanish siyosati, ilova ruxsatlari va tashqi tarmoq qurilmalari kabi qismlar alohida tekshiruv talab qiladi. Xavfsizlik bali loyiha uchun soddalashtirilgan ko'rsatkichdir.

## Audit mezonlari va manbalari

Windows GUI dagi **Audit asoslari** bo'limi har bir mezon qanday tekshirilishini va rasmiy manbaga olib boruvchi havolani ko'rsatadi. Audit topilmasidagi **Audit asosi** ustuni shu topilma bilan bog'liq manbalarni nomlaydi. Havola ustiga ikki marta bosib rasmiy sahifani oching. Linux statik auditida `--sources` umumiy manbalar ro'yxatini beradi; har topilma ostida unga mos manba havolalari chiqadi.

NIST va Microsoft hujjatlari ochiq. PCI DSS va ISO standartlarining to'liq matni mualliflik/litsenziya shartlari bilan cheklanishi mumkin; dastur to'liq matnni nusxalamaydi, rasmiy katalog yoki standart sahifasiga havola beradi. Manbalar audit mezonlarini asoslaydi, lekin dastur ularning to'liq muvofiqlik bahosini bermaydi. O'RQ-764 qonuni umumiy mahalliy kontekst sifatida keltirilgan, koddagi har bir tekshiruvga bevosita qonuniy talab sifatida talqin qilinmaydi.

## Cheklov

`lab_setup.sh`, `listeners.py` va `rules_*.v4` Linux namespace/iptables laboratoriyasiga xos fayllardir. Ular Windows'da WAN/LAN/DMZ virtual topologiyasini yaratmaydi. Windows grafik ilovasi esa kompyuterning amaldagi Defender Firewall konfiguratsiyasini audit qiladi. `rules_*.v4` namunalari va `natijalar` papkasi mavzuning Linux laboratoriyasi uchun saqlanadi.
