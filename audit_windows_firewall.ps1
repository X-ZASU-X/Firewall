<#
Windows Defender Firewall uchun o'qish rejimidagi konfiguratsiya auditi.
Administrator PowerShell tavsiya etiladi. Tizim qoidalarini o'zgartirmaydi.
#>
[CmdletBinding()]
param(
    [string]$OutputPath = ""
)

$ErrorActionPreference = 'Stop'
# Python GUI JSON capture is UTF-8; keep PowerShell's redirected stdout aligned.
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
$findings = [System.Collections.Generic.List[object]]::new()
$securityChecks = [System.Collections.Generic.List[object]]::new()

function Get-FindingBasis([string]$Title) {
    if ($Title -match 'Defender|virus bazasi') { return 'Microsoft Learn: Get-MpComputerStatus' }
    if ($Title -match 'Remote Desktop') { return 'Microsoft Learn: Windows Firewall rules; Microsoft Learn: Get-NetFirewallProfile' }
    if ($Title -match 'UAC') { return 'Microsoft Learn: UAC settings and configuration' }
    if ($Title -match 'BitLocker') { return 'Microsoft Learn: BitLocker operations guide' }
    if ($Title -match 'Secure Boot') { return 'Microsoft Learn: Confirm-SecureBootUEFI' }
    if ($Title -match 'SMB') { return 'Microsoft Learn: Detect, enable, and disable SMBv1/v2/v3' }
    if ($Title -match 'profil|trafik|manbadan|portga|xizmatga') { return 'NIST SP 800-41 Rev. 1; CIS Controls v8.1; Microsoft Learn: Windows Firewall rules' }
    return 'NIST SP 800-41 Rev. 1; loyiha evristik mezoni'
}

function Add-Finding([string]$Severity, [string]$Title, [string]$Recommendation) {
    $findings.Add([pscustomobject]@{ Severity=$Severity; Finding=$Title; Recommendation=$Recommendation; Basis=(Get-FindingBasis $Title) })
}

function Get-SensitivePortAdvice([int]$Port) {
    switch ($Port) {
        { $_ -in 1433,3306,5432 } { return 'Ma’lumotlar bazasi xizmatini ommaviy interfeysga bog‘lamang; firewall manbasini faqat shu bazaga muhtoj ilova serverlari IP manzillariga cheklang.' }
        3389 { return 'RDP kerak bo‘lmasa qoidani o‘chiring; kerak bo‘lsa NLA ni yoqing va faqat VPN yoki belgilangan administrator IP manzillariga ruxsat bering.' }
        445 { return 'SMB ni internetdan bloklang; faqat ishonchli ichki subnet/VPN manzillariga ruxsat bering va SMB1 o‘chiqligini tekshiring.' }
        6379 { return 'Redis portini public tarmoqda ochmang; loopback yoki private interfeysga bog‘lang va faqat ilova serveri subnetiga ruxsat bering.' }
        27017 { return 'MongoDB portini public tarmoqda ochmang; private interfeys va faqat ilova serverlari IP manzillaridan foydalaning.' }
        9200 { return 'Elasticsearch API portini public tarmoqda ochmang; private interfeysga bog‘lang va boshqaruv/ilova subnetlari bilan cheklang.' }
        default { return 'Ushbu xizmat kerak bo‘lmasa qoidani o‘chiring; kerak bo‘lsa faqat xizmatga muhtoj aniq manba IP/subnetlariga ruxsat bering.' }
    }
}

function Get-PlaintextPortAdvice([int]$Port) {
    switch ($Port) {
        21 { return 'FTP o‘rniga SFTP yoki FTPS ishlating; eski xizmatni to‘xtatib, ushbu qoidani olib tashlang yoki manbani aniq boshqaruv subnetiga cheklang.' }
        23 { return 'Telnet xizmatini o‘chirib, SSH dan foydalaning; 23-port uchun ushbu inbound ruxsatni olib tashlang.' }
        69 { return 'TFTP kerak bo‘lmasa o‘chiring; zarur bo‘lsa faqat alohida provisioning subneti va aniq qurilmalarga ruxsat bering.' }
        161 { return 'SNMPv1/v2c o‘rniga SNMPv3 ishlating; UDP 161 ni faqat monitoring serverining IP manziliga cheklang.' }
        513 { return 'rlogin xizmatini o‘chirib, SSH bilan almashtiring; 513-port uchun inbound qoidani olib tashlang.' }
        default { return 'Xizmatni o‘chirib, shifrlangan muqobilga o‘ting; vaqtincha kerak bo‘lsa faqat aniq manba IP manzillariga ruxsat bering.' }
    }
}

function Get-ManagementPortAdvice([int]$Port) {
    switch ($Port) {
        22 { return 'SSH boshqaruvini faqat administrator VPN/subnetidan ruxsat qiling; parol autentifikatsiyasini o‘chirib, kalitli autentifikatsiyadan foydalaning.' }
        3389 { return 'RDP uchun NLA ni yoqing, VPN yoki RD Gateway orqali kiriting va faqat administrator manzillarini ruxsat eting.' }
        8080 { return 'Boshqaruv panelini internetga ochmang; VPN ortiga o‘tkazing va imkon bo‘lsa HTTPS portidan foydalaning.' }
        8443 { return 'Boshqaruv panelini faqat administrator VPN/subnetiga cheklang; sertifikat va ko‘p omilli autentifikatsiyani talab qiling.' }
        default { return 'Boshqaruv xizmatini faqat administrator VPN/subnetiga cheklang; public manbalardan keladigan ruxsatni olib tashlang.' }
    }
}

try {
    $profiles = Get-NetFirewallProfile -PolicyStore ActiveStore
    foreach ($profile in $profiles) {
        if (-not $profile.Enabled) {
            Add-Finding 'YUQORI' "$($profile.Name) profili o'chirilgan" "$($profile.Name) tarmoq profilida Windows Defender Firewall'ni yoqing; agar profil GPO bilan boshqarilsa, tegishli GPO sozlamasini tuzating."
        }
        if ($profile.DefaultInboundAction -eq 'Allow') {
            Add-Finding 'YUQORI' "$($profile.Name) kiruvchi trafik uchun standart siyosati Allow" "$($profile.Name) profilining Default inbound action qiymatini Block qiling; kerakli ilovalar uchun alohida, manba/porti cheklangan ruxsat qoidalarini saqlang."
        }
        if (-not $profile.LogBlocked) {
            Add-Finding "O'RTA" "$($profile.Name) profilida bloklangan trafik jurnali o'chik" "$($profile.Name) profili uchun LogBlocked ni yoqing; log fayli hajmi va saqlash muddatini tashkilot kuzatuv talabiga moslang."
        }
    }

    $rules = Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -Direction Inbound -Action Allow
    foreach ($rule in $rules) {
        $address = $rule | Get-NetFirewallAddressFilter
        $port = $rule | Get-NetFirewallPortFilter
        $remoteAny = ($address.RemoteAddress | Where-Object { $_ -in @('Any','AnyV4','AnyV6','0.0.0.0/0','::/0') }).Count -gt 0
        if (-not $remoteAny) { continue }
        # Inbound qoida uchun xizmat porti LocalPort maydonida bo'ladi.
        $ports = @($port.LocalPort | Where-Object { $_ -match '^\d+$' } | ForEach-Object { [int]$_ })
        $protocol = [string]$port.Protocol
        $ruleName = [string]$rule.DisplayName
        $sensitive = $ports | Where-Object { $_ -in @(1433,3306,3389,445,5432,6379,9200,27017) }
        $plaintext = $ports | Where-Object { $_ -in @(21,23,69,161,513) }
        $management = $ports | Where-Object { $_ -in @(22,3389,8080,8443) }
        if ($sensitive) {
            $advice = @($sensitive | ForEach-Object { Get-SensitivePortAdvice ([int]$_) } | Select-Object -Unique) -join ' '
            Add-Finding 'KRITIK' "'$ruleName' qoidasi: istalgan manbadan $protocol $($sensitive -join ', ') portlariga ruxsat" "'$ruleName' qoidasini tekshiring. $advice"
        } elseif ($plaintext) {
            $advice = @($plaintext | ForEach-Object { Get-PlaintextPortAdvice ([int]$_) } | Select-Object -Unique) -join ' '
            Add-Finding 'YUQORI' "'$ruleName' qoidasi: istalgan manbadan $protocol $($plaintext -join ', ') portlariga ruxsat" "'$ruleName' qoidasini tekshiring. $advice"
        } elseif ($management) {
            $advice = @($management | ForEach-Object { Get-ManagementPortAdvice ([int]$_) } | Select-Object -Unique) -join ' '
            Add-Finding 'YUQORI' "'$ruleName' qoidasi: istalgan manbadan boshqaruv $protocol $($management -join ', ') portlariga ruxsat" "'$ruleName' qoidasini tekshiring. $advice"
        } elseif ($port.LocalPort -contains 'Any') {
            Add-Finding "O'RTA" "'$ruleName' qoidasi istalgan manbadan barcha portlarga ruxsat beradi" "Agar '$ruleName' zarur bo‘lmasa o‘chiring. Zarur bo‘lsa xizmatning aniq executable/service, protokol va local portini belgilang; masofaviy manbani kerakli subnetlarga, profilni esa zarur tarmoq turiga cheklang."
        }
    }
} catch {
    Write-Error "Firewall ma'lumotlarini o'qib bo'lmadi. Windows PowerShell 5.1+ va NetSecurity moduli kerak. Tafsilot: $_"
    exit 1
}

# Defender, RDP, UAC va SMB sozlamalari alohida tekshiriladi: ayrim Windows
# nashrlarida tegishli modul/xususiyat mavjud bo'lmasligi mumkin.
$mp = $null
try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch { }
if ($null -eq $mp) {
    $securityChecks.Add([pscustomobject]@{ Check='Microsoft Defender real-time protection'; Value='Holat o‘qilmadi'; Status='TEKSHIRILMADI' })
    $securityChecks.Add([pscustomobject]@{ Check='Defender signature age (days)'; Value='Sana o‘qilmadi'; Status='TEKSHIRILMADI' })
} else {
    $rtp = $mp.RealTimeProtectionEnabled
    $mode = [string]$mp.AMRunningMode
    if ($null -eq $rtp) {
        $securityChecks.Add([pscustomobject]@{ Check='Microsoft Defender real-time protection'; Value='Qiymat mavjud emas'; Status='TEKSHIRILMADI' })
    } elseif (-not $rtp -and $mode -match 'Passive|EDR Block') {
        $securityChecks.Add([pscustomobject]@{ Check='Microsoft Defender real-time protection'; Value="Faol antivirus rejimi: $mode"; Status='ASOSIY ANTIVIRUS EMAS' })
    } else {
        $securityChecks.Add([pscustomobject]@{ Check='Microsoft Defender real-time protection'; Value=[bool]$rtp; Status=$(if ($rtp) {'OK'} else {'XAVF'}) })
        if (-not $rtp) { Add-Finding 'YUQORI' 'Microsoft Defender real-time himoyasi o‘chiq' 'Windows Security va faol antivirus provayderi holatini tekshiring.' }
    }

    $updated = $mp.AntivirusSignatureLastUpdated
    if ($null -eq $updated -or [datetime]$updated -le [datetime]'1601-01-02') {
        $securityChecks.Add([pscustomobject]@{ Check='Defender signature age (days)'; Value='Sana mavjud emas'; Status='TEKSHIRILMADI' })
    } else {
        $sigAge = ((Get-Date) - [datetime]$updated).TotalDays
        $securityChecks.Add([pscustomobject]@{ Check='Defender signature age (days)'; Value=[math]::Round($sigAge,1); Status=$(if ($sigAge -le 7) {'OK'} else {'ESKI'}) })
    if ($sigAge -gt 7) { Add-Finding 'O''RTA' "Defender imzolari $([math]::Round($sigAge,1)) kundan beri yangilanmagan" 'Windows Security > Virus & threat protection > Protection updates orqali yangilang. Tashkilot qurilmasi bo‘lsa, WSUS/Intune siyosati va oxirgi muvaffaqiyatli sinxronlashni tekshiring.' }
    }
}

$rdp = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -ErrorAction SilentlyContinue).fDenyTSConnections
if ($null -eq $rdp) {
    $securityChecks.Add([pscustomobject]@{ Check='Remote Desktop (RDP)'; Value='O‘qilmadi'; Status='TEKSHIRILMADI' })
} else {
    $rdpEnabled = ($rdp -eq 0)
    $securityChecks.Add([pscustomobject]@{ Check='Remote Desktop (RDP)'; Value=$(if ($rdpEnabled) {'Yoqilgan'} else {'O‘chiq'}); Status=$(if ($rdpEnabled) {'YOQILGAN'} else {'OK'}) })
    if ($rdpEnabled) { Add-Finding 'O''RTA' 'Remote Desktop yoqilgan' 'RDP ishlatilmasa Settings > System > Remote Desktop orqali o‘chiring. Kerak bo‘lsa NLA ni yoqing, VPN/RD Gateway ortiga o‘tkazing va firewall qoidasini faqat administrator subnetiga cheklang.' }
}

$uac = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -ErrorAction SilentlyContinue).EnableLUA
if ($null -eq $uac) {
    $securityChecks.Add([pscustomobject]@{ Check='UAC (EnableLUA)'; Value='O‘qilmadi'; Status='TEKSHIRILMADI' })
} else {
    $securityChecks.Add([pscustomobject]@{ Check='UAC (EnableLUA)'; Value=$uac; Status=$(if ($uac -eq 1) {'OK'} else {'XAVF'}) })
    if ($uac -ne 1) { Add-Finding 'YUQORI' 'UAC o‘chiq' 'EnableLUA ni yoqing (UAC sliderini tavsiya etilgan darajaga qaytaring); o‘zgarish kuchga kirishi uchun kompyuterni qayta yuklang va eski ilovalar bilan mosligini tekshiring.' }
}

try {
    $volume = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
    $bitlockerOn = $volume.ProtectionStatus -eq 'On'
    $securityChecks.Add([pscustomobject]@{ Check='BitLocker system drive protection'; Value=[string]$volume.ProtectionStatus; Status=$(if ($bitlockerOn) {'OK'} else {'OCHIQ_EMAS'}) })
    if (-not $bitlockerOn -and $volume.ProtectionStatus -eq 'Off') { Add-Finding 'O''RTA' 'Tizim diskida BitLocker himoyasi o‘chiq' 'Qurilma va tashkilot siyosati qo‘llasa BitLocker’ni yoqing; recovery key’ni alohida himoyalangan joyga escrow/backup qilib, tiklash imkonini tekshiring.' }
} catch { $securityChecks.Add([pscustomobject]@{ Check='BitLocker system drive protection'; Value='Tekshirib bolmadi yoki mavjud emas'; Status='TEKSHIRILMADI' }) }

try {
    $secureBoot = Confirm-SecureBootUEFI -ErrorAction Stop
    $securityChecks.Add([pscustomobject]@{ Check='Secure Boot'; Value=[string]$secureBoot; Status=$(if ($secureBoot) {'OK'} else {'OCHIQ_EMAS'}) })
    if (-not $secureBoot) { Add-Finding 'O''RTA' 'Secure Boot faol emas' 'Qurilma UEFI va operatsion tizim qo‘llashini tekshiring; firmware sozlamasida Secure Boot’ni yoqing. Legacy boot yoki uchinchi tomon bootloader ishlatilsa, avval moslik/recovery rejasini tekshiring.' }
} catch { $securityChecks.Add([pscustomobject]@{ Check='Secure Boot'; Value='UEFI yoki virtual mashina sabab tekshirib bolmadi'; Status='TEKSHIRILMADI' }) }

try {
    $smb = Get-SmbServerConfiguration -ErrorAction Stop
    $securityChecks.Add([pscustomobject]@{ Check='SMB1 protocol'; Value=[string]$smb.EnableSMB1Protocol; Status=$(if ($smb.EnableSMB1Protocol) {'XAVF'} else {'OK'}) })
    if ($smb.EnableSMB1Protocol) { Add-Finding 'YUQORI' 'SMB1 server protokoli yoqilgan' 'Avval SMB1 ga bog‘liq eski qurilma va ilovalarni aniqlang; moslik tasdiqlansa SMB1 server komponentini o‘chirib, SMB2/SMB3 ga o‘ting. O‘zgarishdan keyin eski mijozlar ulanishini tekshiring.' }
    $securityChecks.Add([pscustomobject]@{ Check='SMB server signing'; Value=[string]$smb.RequireSecuritySignature; Status=$(if ($smb.RequireSecuritySignature) {'OK'} else {'IXTIYORIY'}) })
} catch { $securityChecks.Add([pscustomobject]@{ Check='SMB server settings'; Value='Ushbu Windows nashrida mavjud emas'; Status='TEKSHIRILMADI' }) }

$listeners = @()
try {
    $listeners = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | ForEach-Object {
        $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
        [pscustomobject]@{ Protocol='TCP'; LocalAddress=$_.LocalAddress; LocalPort=$_.LocalPort; Process=$(if ($proc) {$proc.ProcessName} else {'Noma’lum'}); PID=$_.OwningProcess }
    })
} catch { }
$udpEndpoints = @()
try {
    $udpEndpoints = @(Get-NetUDPEndpoint -ErrorAction Stop | ForEach-Object {
        $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
        [pscustomobject]@{ Protocol='UDP'; LocalAddress=$_.LocalAddress; LocalPort=$_.LocalPort; Process=$(if ($proc) {$proc.ProcessName} else {'Noma’lum'}); PID=$_.OwningProcess }
    })
} catch { }
$listeners += $udpEndpoints

$countsBySeverity = @{}
foreach ($severity in @('KRITIK','YUQORI',"O'RTA",'PAST')) {
    $countsBySeverity[$severity] = @($findings | Where-Object Severity -eq $severity).Count
}
# Cap each severity's contribution so a large built-in rule set cannot alone
# force the score to zero. The detailed findings remain individually visible.
$penalty = 15 * [Math]::Min(3, $countsBySeverity['KRITIK']) +
    8 * [Math]::Min(5, $countsBySeverity['YUQORI']) +
    4 * [Math]::Min(8, $countsBySeverity["O'RTA"]) +
    [Math]::Min(10, $countsBySeverity['PAST'])
$score = [Math]::Max(0, 100 - $penalty)
$auditBasis = @(
    [pscustomobject]@{ Criterion='Firewall profillari va kiruvchi standart siyosat'; Method='Get-NetFirewallProfile: Enabled, DefaultInboundAction'; Source='Microsoft Learn: Get-NetFirewallProfile; NIST SP 800-41 Rev. 1'; Url='https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallprofile ; https://csrc.nist.gov/pubs/sp/800/41/r1/final' },
    [pscustomobject]@{ Criterion='Bloklangan trafik jurnali'; Method='Har profilning LogBlocked holati'; Source='Microsoft Learn: Configure Windows Firewall logging'; Url='https://learn.microsoft.com/en-us/windows/security/threat-protection/windows-firewall/configure-the-windows-firewall-log' },
    [pscustomobject]@{ Criterion='Keng inbound allow qoidalari'; Method='Istalgan manbadan ruxsat va portlar evristik ro‘yxati'; Source='NIST SP 800-41 Rev. 1; CIS Controls v8.1; Microsoft Learn: Windows Firewall rules'; Url='https://csrc.nist.gov/pubs/sp/800/41/r1/final ; https://www.cisecurity.org/controls/v8-1 ; https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules' },
    [pscustomobject]@{ Criterion='Defender holati'; Method='Get-MpComputerStatus: real-time himoya va imzo sanasi'; Source='Microsoft Learn: Get-MpComputerStatus'; Url='https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus' },
    [pscustomobject]@{ Criterion='UAC'; Method='EnableLUA registr qiymati'; Source='Microsoft Learn: UAC settings and configuration'; Url='https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration' },
    [pscustomobject]@{ Criterion='RDP'; Method='Terminal Server fDenyTSConnections registr qiymati'; Source='Microsoft Learn: Windows Firewall rules'; Url='https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules' },
    [pscustomobject]@{ Criterion='BitLocker'; Method='Get-BitLockerVolume: system drive ProtectionStatus'; Source='Microsoft Learn: BitLocker operations guide'; Url='https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/operations-guide' },
    [pscustomobject]@{ Criterion='Secure Boot'; Method='Confirm-SecureBootUEFI natijasi'; Source='Microsoft Learn: Confirm-SecureBootUEFI'; Url='https://learn.microsoft.com/en-us/powershell/module/secureboot/confirm-securebootuefi' },
    [pscustomobject]@{ Criterion='SMB1 va SMB signing'; Method='Get-SmbServerConfiguration qiymatlari'; Source='Microsoft Learn: Detect, enable, and disable SMBv1/v2/v3'; Url='https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3' },
    [pscustomobject]@{ Criterion='Segmentatsiya va xavfsizlik nazorati'; Method='Umumiy audit konteksti; bu loyiha to‘liq muvofiqlikni tasdiqlamaydi'; Source='ISO/IEC 27001:2022; PCI DSS document library'; Url='https://www.iso.org/standard/27001 ; https://www.pcisecuritystandards.org/document_library/' },
    [pscustomobject]@{ Criterion='Mahalliy huquqiy kontekst'; Method='Umumiy kiberxavfsizlik konteksti; tekshiruvlarning bevosita checklisti emas'; Source='O‘zbekiston Respublikasi O‘RQ-764'; Url='https://lex.uz/uz/docs/-5960604' }
)
$report = [pscustomobject]@{
    AuditedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz')
    Host = $env:COMPUTERNAME
    EnabledProfiles = @($profiles | Where-Object Enabled | ForEach-Object Name)
    Findings = @($findings)
    SecurityChecks = @($securityChecks)
    Listeners = @($listeners)
    SecurityScore = $score
    AuditBasis = $auditBasis
    FindingCountsBySeverity = $countsBySeverity
    ScoreNote = "Soddalashtirilgan evristik ko'rsatkich; har bir daraja uchun topilmalar soni bo'yicha jarima chegaralangan. Rasmiy sertifikat yoki to'liq xavfsizlik bahosi emas."
}
$json = $report | ConvertTo-Json -Depth 6
if ($OutputPath) { $json | Set-Content -LiteralPath $OutputPath -Encoding UTF8 }
$report | ConvertTo-Json -Depth 6
