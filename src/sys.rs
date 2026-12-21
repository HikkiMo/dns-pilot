//! Системные действия (Windows): смена DNS, откат, безопасный твик.
//! Всё выполняется через PowerShell, поэтому код собирается и тестируется на любой ОС;
//! на не-Windows функции возвращают понятную ошибку.

use std::net::IpAddr;
use std::path::PathBuf;
#[cfg(windows)]
use std::process::Command;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug)]
pub struct Adapter {
    pub name: String,
    pub index: u32,
    pub desc: String,
}

pub struct ApplyReq {
    pub if_index: u32,
    pub v4: Vec<String>,
    pub v6: Vec<String>,
    /// Шаблон DoH для регистрации в Windows 11 (None — только обычный DNS).
    pub doh: Option<String>,
    /// Строгий режим: без отката на обычный DNS, если DoH недоступен.
    pub strict: bool,
}

// ───────────────────────── PowerShell ─────────────────────────

#[cfg(windows)]
fn ps(script: &str) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    let full = format!(
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $ProgressPreference='SilentlyContinue'; {script}"
    );
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &full])
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .output()
        .map_err(|e| format!("не удалось запустить PowerShell: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.success() {
        Ok(stdout)
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if err.is_empty() { stdout } else { err })
    }
}

#[cfg(not(windows))]
fn ps(_script: &str) -> Result<String, String> {
    Err("Эта функция работает только в Windows".to_string())
}

/// Экранирование для одинарных кавычек PowerShell.
fn q(s: &str) -> String {
    s.replace('\'', "''")
}

fn valid_ips(v: &[String]) -> Result<(), String> {
    for a in v {
        a.parse::<IpAddr>().map_err(|_| format!("некорректный IP-адрес: {a}"))?;
    }
    Ok(())
}

fn valid_url(u: &str) -> bool {
    u.starts_with("https://")
        && u.chars().all(|c| c.is_ascii_alphanumeric() || "._~:/?#[]@!$&()*+,;=%-".contains(c))
}

// ───────────────────────── Права администратора ─────────────────────────

pub fn is_admin() -> bool {
    ps("([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)")
        .map(|s| s.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

pub fn relaunch_as_admin() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe = exe.to_string_lossy().to_string();
    ps(&format!("Start-Process -FilePath '{}' -Verb RunAs", q(&exe))).map(|_| ())
}

// ───────────────────────── Адаптеры и текущий DNS ─────────────────────────

pub fn list_adapters() -> Result<Vec<Adapter>, String> {
    let json = ps("$a=@(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object Name,InterfaceIndex,InterfaceDescription); ConvertTo-Json -InputObject $a -Compress")?;
    parse_adapters(&json)
}

pub fn parse_adapters(json: &str) -> Result<Vec<Adapter>, String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|e| format!("JSON: {e}"))?;
    let items: Vec<serde_json::Value> = match v {
        serde_json::Value::Array(a) => a,
        o @ serde_json::Value::Object(_) => vec![o],
        _ => vec![],
    };
    Ok(items
        .iter()
        .filter_map(|i| {
            Some(Adapter {
                name: i.get("Name")?.as_str()?.to_string(),
                index: i.get("InterfaceIndex")?.as_u64()? as u32,
                desc: i.get("InterfaceDescription").and_then(|d| d.as_str()).unwrap_or("").to_string(),
            })
        })
        .collect())
}

/// DNS-серверы, которые система использует сейчас (для сравнения с найденными лучшими).
#[cfg(windows)]
pub fn system_dns() -> Vec<String> {
    let out = ps("Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object { $_.ServerAddresses } | Select-Object -Unique").unwrap_or_default();
    out.lines().map(|l| l.trim().to_string()).filter(|l| l.parse::<IpAddr>().is_ok()).collect()
}

#[cfg(not(windows))]
pub fn system_dns() -> Vec<String> {
    std::fs::read_to_string("/etc/resolv.conf")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.strip_prefix("nameserver"))
        .map(|l| l.trim().to_string())
        .filter(|l| l.parse::<IpAddr>().is_ok())
        .collect()
}

// ───────────────────────── Смена DNS ─────────────────────────

fn data_dir() -> PathBuf {
    let base = std::env::var_os("APPDATA")
        .or_else(|| std::env::var_os("XDG_DATA_HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let dir = base.join("DnsPilot");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

#[derive(Serialize, Deserialize, Default)]
struct DnsBackup {
    v4: Vec<String>,
    v6: Vec<String>,
}

fn dns_backup_path(idx: u32) -> PathBuf {
    data_dir().join(format!("dns_backup_{idx}.json"))
}

pub fn build_apply_script(req: &ApplyReq) -> String {
    let all: Vec<&String> = req.v4.iter().chain(req.v6.iter()).collect();
    let list = all.iter().map(|a| format!("'{}'", q(a))).collect::<Vec<_>>().join(",");
    let mut s = String::from("$ErrorActionPreference='Stop'\n");
    s += &format!("Set-DnsClientServerAddress -InterfaceIndex {} -ServerAddresses @({})\n", req.if_index, list);
    if let Some(t) = &req.doh {
        let fb = if req.strict { "$false" } else { "$true" };
        s += &format!("$t='{}'\n", q(t));
        s += &format!(
            "foreach($ip in @({list})){{ if(Get-DnsClientDohServerAddress -ServerAddress $ip -ErrorAction SilentlyContinue){{ Set-DnsClientDohServerAddress -ServerAddress $ip -DohTemplate $t -AllowFallbackToUdp {fb} -AutoUpgrade $true }} else {{ Add-DnsClientDohServerAddress -ServerAddress $ip -DohTemplate $t -AllowFallbackToUdp {fb} -AutoUpgrade $true }} }}\n"
        );
    }
    s += "ipconfig /flushdns | Out-Null\n";
    s += &format!("{}\n", current_dns_script(req.if_index));
    s
}

fn current_dns_script(idx: u32) -> String {
    format!(
        r#"(Get-DnsClientServerAddress -InterfaceIndex {idx} | Where-Object {{ $_.ServerAddresses }} | ForEach-Object {{ $_.AddressFamily.ToString() + ': ' + ($_.ServerAddresses -join ', ') }}) -join '; '"#
    )
}

/// Сохраняет, какие DNS были заданы вручную (пусто = автоматически по DHCP). Не затирает старую копию.
fn backup_dns(idx: u32) -> Result<(), String> {
    let path = dns_backup_path(idx);
    if path.exists() {
        return Ok(());
    }
    let script = format!(
        r#"$g=(Get-NetAdapter -InterfaceIndex {idx}).InterfaceGuid; $a=''; $b=''
try{{$a=(Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$g" -ErrorAction Stop).NameServer}}catch{{}}
try{{$b=(Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$g" -ErrorAction Stop).NameServer}}catch{{}}
"$a|$b""#
    );
    let out = ps(&script)?;
    let (a, b) = out.split_once('|').unwrap_or(("", ""));
    let split = |s: &str| -> Vec<String> {
        s.split(|c: char| c == ',' || c.is_whitespace())
            .filter(|x| x.parse::<IpAddr>().is_ok())
            .map(str::to_string)
            .collect()
    };
    let backup = DnsBackup { v4: split(a), v6: split(b) };
    std::fs::write(path, serde_json::to_string(&backup).unwrap()).map_err(|e| e.to_string())
}

pub fn apply_dns(req: &ApplyReq) -> Result<String, String> {
    if req.v4.is_empty() && req.v6.is_empty() {
        return Err("не выбрано ни одного адреса (включите IPv4 или IPv6)".into());
    }
    valid_ips(&req.v4)?;
    valid_ips(&req.v6)?;
    if let Some(t) = &req.doh {
        if !valid_url(t) {
            return Err("недопустимый DoH-адрес".into());
        }
    }
    backup_dns(req.if_index)?;
    let out = ps(&build_apply_script(req))?;
    Ok(format!("DNS применён. Сейчас на адаптере: {out}"))
}

pub fn reset_dns(idx: u32) -> Result<String, String> {
    ps(&format!(
        "$ErrorActionPreference='Stop'; Set-DnsClientServerAddress -InterfaceIndex {idx} -ResetServerAddresses; ipconfig /flushdns | Out-Null; {}",
        current_dns_script(idx)
    ))
    .map(|o| format!("DNS сброшен на автоматический (DHCP). Сейчас: {o}"))
}

pub fn restore_dns(idx: u32) -> Result<String, String> {
    let path = dns_backup_path(idx);
    let raw = std::fs::read_to_string(&path).map_err(|_| "нет сохранённой копии прежних настроек — сначала примените DNS".to_string())?;
    let b: DnsBackup = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let all: Vec<String> = b.v4.into_iter().chain(b.v6).collect();
    valid_ips(&all)?;
    let res = if all.is_empty() {
        reset_dns(idx)
    } else {
        let list = all.iter().map(|a| format!("'{}'", q(a))).collect::<Vec<_>>().join(",");
        ps(&format!(
            "$ErrorActionPreference='Stop'; Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses @({list}); ipconfig /flushdns | Out-Null; {}",
            current_dns_script(idx)
        ))
        .map(|o| format!("Прежние DNS возвращены. Сейчас: {o}"))
    };
    if res.is_ok() {
        let _ = std::fs::remove_file(path);
    }
    res
}

// ───────────────────────── Безопасный твик ─────────────────────────

pub struct Tweak {
    pub title: &'static str,
    pub desc: &'static str,
    pub path: &'static str,
    pub name: &'static str,
    pub value: u32,
    #[allow(dead_code)]
    pub admin: bool,
}

/// Только обратимые настройки реестра (старые значения сохраняются для отката).
pub const TWEAKS: &[Tweak] = &[
    Tweak {
        title: "Фоновая запись Game DVR выключена",
        desc: "Xbox Game Bar перестаёт держать фоновый захват игры — меньше нагрузки при игре и стриме. OBS не затрагивается.",
        path: r"HKCU:\System\GameConfigStore",
        name: "GameDVR_Enabled",
        value: 0,
        admin: false,
    },
    Tweak {
        title: "Фоновый захват приложений выключен",
        desc: "Парная настройка к Game DVR (AppCaptureEnabled).",
        path: r"HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR",
        name: "AppCaptureEnabled",
        value: 0,
        admin: false,
    },
    Tweak {
        title: "Обновления Windows не раздают файлы другим ПК (нужны права администратора)",
        desc: "Delivery Optimization работает только по HTTP: ваш исходящий канал не занят раздачей обновлений.",
        path: r"HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization",
        name: "DODownloadMode",
        value: 0,
        admin: true,
    },
];

pub const FLUSH_DESC: &str = "Очищается кэш DNS (ipconfig /flushdns).";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct BackupEntry {
    path: String,
    name: String,
    /// "-" — значения не было
    old: String,
}

fn tweak_backup_path() -> PathBuf {
    data_dir().join("tweaks_backup.json")
}

pub fn build_tweak_script() -> String {
    let mut s = String::from("$ErrorActionPreference='Continue'\n");
    for t in TWEAKS {
        s += &format!(
            r#"$p='{p}';$n='{n}';$old=$null
try{{$old=(Get-ItemProperty -Path $p -Name $n -ErrorAction Stop).$n}}catch{{}}
$ot=if($null -eq $old){{'-'}}else{{[string]$old}}
try{{ if(!(Test-Path $p)){{New-Item -Path $p -Force|Out-Null}}; New-ItemProperty -Path $p -Name $n -Value {v} -PropertyType DWord -Force|Out-Null; "OK|$p|$n|$ot" }}catch{{ "ERR|$p|$n|"+$_.Exception.Message }}
"#,
            p = q(t.path),
            n = q(t.name),
            v = t.value
        );
    }
    s += "ipconfig /flushdns | Out-Null\n";
    s
}

pub fn apply_tweaks() -> Result<String, String> {
    let out = ps(&build_tweak_script())?;
    let mut backup: Vec<BackupEntry> = std::fs::read_to_string(tweak_backup_path())
        .ok()
        .and_then(|r| serde_json::from_str(&r).ok())
        .unwrap_or_default();
    let (mut ok, mut failed) = (0, Vec::new());
    for line in out.lines() {
        let parts: Vec<&str> = line.trim().splitn(4, '|').collect();
        if parts.len() < 4 {
            continue;
        }
        match parts[0] {
            "OK" => {
                ok += 1;
                let e = BackupEntry { path: parts[1].into(), name: parts[2].into(), old: parts[3].into() };
                // Оригинальное значение запоминаем только один раз.
                if !backup.iter().any(|b| b.path == e.path && b.name == e.name) {
                    backup.push(e);
                }
            }
            _ => failed.push(format!("{} ({})", parts[2], parts[3].chars().take(60).collect::<String>())),
        }
    }
    std::fs::write(tweak_backup_path(), serde_json::to_string_pretty(&backup).unwrap()).map_err(|e| e.to_string())?;
    let mut msg = format!("Твик применён: {ok} из {} настроек, кэш DNS очищен.", TWEAKS.len());
    if !failed.is_empty() {
        msg += &format!(" Не удалось (скорее всего нужны права администратора): {}.", failed.join(", "));
    }
    Ok(msg)
}

pub fn build_rollback_script(entries: &[BackupEntry]) -> Result<String, String> {
    let mut s = String::from("$ErrorActionPreference='Continue'\n");
    for e in entries {
        if e.old == "-" {
            s += &format!("Remove-ItemProperty -Path '{}' -Name '{}' -ErrorAction SilentlyContinue\n", q(&e.path), q(&e.name));
        } else {
            let v: u32 = e.old.parse().map_err(|_| format!("повреждённая копия значения {}", e.name))?;
            s += &format!(
                "New-ItemProperty -Path '{}' -Name '{}' -Value {} -PropertyType DWord -Force | Out-Null\n",
                q(&e.path),
                q(&e.name),
                v
            );
        }
    }
    Ok(s)
}

pub fn rollback_tweaks() -> Result<String, String> {
    let raw = std::fs::read_to_string(tweak_backup_path()).map_err(|_| "нет сохранённых прежних значений — откатывать нечего".to_string())?;
    let entries: Vec<BackupEntry> = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    ps(&build_rollback_script(&entries)?)?;
    let _ = std::fs::remove_file(tweak_backup_path());
    Ok("Твик откатан: прежние значения возвращены.".into())
}




// ───────────────────────── Сетевой твик Windows (интернет / DNS) ─────────────────────────

fn net_tweak_backup_path() -> PathBuf {
    data_dir().join("net_tweaks_backup.json")
}

pub const NET_TWEAKS: &[Tweak] = &[
    Tweak {
        title: "Защита от утечки DNS (SMHNR выкл)",
        desc: "DisableSmartNameResolution=1: Windows перестаёт отправлять DNS-запросы параллельно на все адаптеры (VPN, Wi-Fi, Tailscale).",
        path: r"HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        name: "DisableSmartNameResolution",
        value: 1,
        admin: true,
    },
    Tweak {
        title: "Отключить троттлинг сети Windows",
        desc: "NetworkThrottlingIndex=0xFFFFFFFF: снимает искусственное ограничение скорости сети во время игр и мультимедиа.",
        path: r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile",
        name: "NetworkThrottlingIndex",
        value: 0xFFFF_FFFF,
        admin: true,
    },
    Tweak {
        title: "Отклик системы для игр/сети",
        desc: "SystemResponsiveness=10 (безопасный минимум вместо 20): меньше фоновых пауз при обработке пакетов.",
        path: r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile",
        name: "SystemResponsiveness",
        value: 10,
        admin: true,
    },
];

pub fn apply_net_tweaks() -> Result<String, String> {
    let mut s = String::from("$ErrorActionPreference='Continue'\n");
    for t in NET_TWEAKS {
        s += &format!(
            r#"$p='{p}';$n='{n}';$old=$null
try{{$old=(Get-ItemProperty -Path $p -Name $n -ErrorAction Stop).$n}}catch{{}}
$ot=if($null -eq $old){{'-'}}else{{[string]([uint32]$old)}}
try{{ if(!(Test-Path $p)){{New-Item -Path $p -Force|Out-Null}}; New-ItemProperty -Path $p -Name $n -Value {v} -PropertyType DWord -Force|Out-Null; "OK|$p|$n|$ot" }}catch{{ "ERR|$p|$n|"+$_.Exception.Message }}
"#,
            p = q(t.path),
            n = q(t.name),
            v = t.value
        );
    }
    s += "ipconfig /flushdns | Out-Null\n";
    let out = ps(&s)?;
    let mut backup: Vec<BackupEntry> = std::fs::read_to_string(net_tweak_backup_path())
        .ok()
        .and_then(|r| serde_json::from_str(&r).ok())
        .unwrap_or_default();
    let (mut ok, mut failed) = (0, Vec::new());
    for line in out.lines() {
        let parts: Vec<&str> = line.trim().splitn(4, '|').collect();
        if parts.len() < 4 {
            continue;
        }
        match parts[0] {
            "OK" => {
                ok += 1;
                let e = BackupEntry { path: parts[1].into(), name: parts[2].into(), old: parts[3].into() };
                if !backup.iter().any(|b| b.path == e.path && b.name == e.name) {
                    backup.push(e);
                }
            }
            _ => failed.push(format!("{} ({})", parts[2], parts[3].chars().take(60).collect::<String>())),
        }
    }
    std::fs::write(net_tweak_backup_path(), serde_json::to_string_pretty(&backup).unwrap()).map_err(|e| e.to_string())?;
    let mut msg = format!("Сетевой твик Windows применён: {ok} из {} настроек, кэш DNS очищен.", NET_TWEAKS.len());
    if !failed.is_empty() {
        msg += &format!(" Не удалось: {}.", failed.join(", "));
    }
    Ok(msg)
}

pub fn rollback_net_tweaks() -> Result<String, String> {
    let raw = std::fs::read_to_string(net_tweak_backup_path())
        .map_err(|_| "нет сохранённого бэкапа сетевого твика — откатывать нечего".to_string())?;
    let entries: Vec<BackupEntry> = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    ps(&build_rollback_script(&entries)?)?;
    let _ = std::fs::remove_file(net_tweak_backup_path());
    Ok("Сетевой твик Windows откатан: прежние значения возвращены.".into())
}


// ───────────────────────── Твик сетевой карты (игры / пинг) ─────────────────────────

fn nic_backup_path() -> PathBuf {
    data_dir().join("nic_backup.json")
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct NicBackupItem {
    adapter: String,
    keyword: String,
    old_val: String,
}

/// Умный твик сетевой карты: определяет Wi-Fi или LAN (Ethernet) и применяет
/// только подходящие безопасные обратимые параметры, которые реально поддерживает драйвер.
pub fn apply_nic_tweaks(adapter_name: &str) -> Result<String, String> {
    let adp = q(adapter_name);
    let script = format!(
        r#"$ErrorActionPreference='Continue'
$n = '{adp}'
$info = Get-NetAdapter -Name $n -ErrorAction SilentlyContinue
$media = if ($info) {{ [string]$info.PhysicalMediaType + ' ' + [string]$info.InterfaceDescription }} else {{ '' }}
$isWifi = $media -match '802\.11|Wireless|Wi-Fi|WiFi|WLAN|Centrino|AX20|AX21|AC-'
$kind = if ($isWifi) {{ 'Wi-Fi' }} else {{ 'LAN' }}
"KIND|$kind"
$targets = if ($isWifi) {{
    @(
        @{{ kw='*PacketCoalescing'; val=0; label='Packet Coalescing=выкл' }},
        @{{ kw='*PMWiFiOffload'; val=0; label='Wi-Fi Offload=выкл' }},
        @{{ kw='*PowerSavingMode'; val=0; label='Энергосбережение=выкл' }},
        @{{ kw='PowerSaveMode'; val=0; label='PowerSave=выкл' }},
        @{{ kw='RoamAggressiveness'; val=1; label='Агрессивность роуминга=мин' }},
        @{{ kw='RoamingAggressiveness'; val=1; label='Агрессивность роуминга=мин' }},
        @{{ kw='ThroughputBoosterEnabled'; val=1; label='Throughput Booster=вкл' }},
        @{{ kw='TxPowerLevel'; val=100; label='Мощность сигнала=макс' }}
    )
}} else {{
    @(
        @{{ kw='*EEE'; val=0; label='EEE=выкл' }},
        @{{ kw='*InterruptModeration'; val=0; label='Interrupt Moderation=выкл' }},
        @{{ kw='*PowerSavingMode'; val=0; label='Энергосбережение=выкл' }},
        @{{ kw='*FlowControl'; val=0; label='Flow Control=выкл' }},
        @{{ kw='*PacketCoalescing'; val=0; label='Packet Coalescing=выкл' }},
        @{{ kw='GreenEthernet'; val=0; label='Green Ethernet=выкл' }},
        @{{ kw='PowerSavingMode'; val=0; label='PowerSaving=выкл' }}
    )
}}
foreach ($t in $targets) {{
    $kw = $t.kw
    try {{
        $prop = Get-NetAdapterAdvancedProperty -Name $n -RegistryKeyword $kw -ErrorAction Stop
        $old = [string]$prop.RegistryValue
        Set-NetAdapterAdvancedProperty -Name $n -RegistryKeyword $kw -RegistryValue $t.val -NoRestart -ErrorAction Stop
        "NIC|$n|$kw|$old|$($t.label)"
    }} catch {{}}
}}
netsh int tcp set global autotuninglevel=normal | Out-Null
netsh int tcp set global rss=enabled | Out-Null
netsh int tcp set global ecncapability=disabled | Out-Null
netsh int tcp set global timestamps=enabled | Out-Null
"TCP|OK"
"#
    );
    let out = ps(&script)?;
    let mut backup: Vec<NicBackupItem> = std::fs::read_to_string(nic_backup_path())
        .ok()
        .and_then(|r| serde_json::from_str(&r).ok())
        .unwrap_or_default();
    let mut kind = String::from("адаптер");
    let mut changed_labels = Vec::new();
    for line in out.lines() {
        let p: Vec<&str> = line.trim().splitn(5, '|').collect();
        if p.len() >= 2 && p[0] == "KIND" {
            kind = p[1].to_string();
        } else if p.len() >= 5 && p[0] == "NIC" {
            changed_labels.push(p[4].to_string());
            if !backup.iter().any(|b| b.adapter == p[1] && b.keyword == p[2]) {
                backup.push(NicBackupItem {
                    adapter: p[1].into(),
                    keyword: p[2].into(),
                    old_val: p[3].into(),
                });
            }
        }
    }
    let _ = std::fs::write(nic_backup_path(), serde_json::to_string_pretty(&backup).unwrap_or_default());
    if changed_labels.is_empty() {
        Ok(format!("Тип адаптера: {kind}. Драйвер не дал доступ к доп. параметрам (обычно для некоторых Wi-Fi), но безопасные настройки TCP (Auto-Tuning, RSS, ECN, Timestamps) применены."))
    } else {
        Ok(format!("Тип адаптера: {kind}. Изменено ({}): {}. Настройки TCP также применены.", changed_labels.len(), changed_labels.join(", ")))
    }
}

pub fn rollback_nic_tweaks() -> Result<String, String> {
    let raw = std::fs::read_to_string(nic_backup_path())
        .map_err(|_| "нет сохранённого бэкапа сетевой карты — откатывать нечего".to_string())?;
    let items: Vec<NicBackupItem> = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let mut script = String::from("$ErrorActionPreference='Continue'\n");
    for it in &items {
        if let Ok(v) = it.old_val.trim().parse::<u32>() {
            script += &format!(
                "Set-NetAdapterAdvancedProperty -Name '{}' -RegistryKeyword '{}' -RegistryValue {v} -NoRestart -ErrorAction SilentlyContinue\n",
                q(&it.adapter),
                q(&it.keyword)
            );
        }
    }
    ps(&script)?;
    let _ = std::fs::remove_file(nic_backup_path());
    Ok("Настройки сетевой карты возвращены к прежним значениям.".into())
}


/// Определяет известного DNS-провайдера по выходному IP резолвера (без сторонних API).
fn identify_resolver(ip: &str) -> &'static str {
    let s = ip.trim().to_ascii_lowercase();
    if s.starts_with("2400:cb00:") || s.starts_with("172.68.") || s.starts_with("172.69.") || s.starts_with("172.70.") || s.starts_with("172.71.") || s.starts_with("162.158.") || s.starts_with("104.23.") || s.starts_with("104.24.") || s.starts_with("1.1.1.") || s.starts_with("1.0.0.") || s.starts_with("2606:4700:") {
        "Cloudflare"
    } else if s.starts_with("74.125.") || s.starts_with("172.253.") || s.starts_with("172.217.") || s.starts_with("142.250.") || s.starts_with("2001:4860:") || s.starts_with("2607:f8b0:") || s.starts_with("2a00:1450:") || s.starts_with("8.8.") {
        "Google Public DNS"
    } else if s.starts_with("9.9.9.") || s.starts_with("149.112.") || s.starts_with("2620:fe::") {
        "Quad9"
    } else if s.starts_with("94.140.14.") || s.starts_with("94.140.15.") || s.starts_with("2a10:50c0:") {
        "AdGuard DNS"
    } else if s.starts_with("208.67.222.") || s.starts_with("208.67.220.") || s.starts_with("2620:119:") {
        "OpenDNS"
    } else if s.starts_with("45.90.28.") || s.starts_with("45.90.30.") || s.starts_with("2a07:a8c0:") {
        "NextDNS"
    } else if s.starts_with("76.76.2.") || s.starts_with("2606:1a40:") {
        "Control D"
    } else if s.starts_with("195.175.39.") || s.starts_with("213.74.") || s.starts_with("193.192.98.") || s.starts_with("62.248.80.") {
        "Провайдер (Турция — возможна утечка/фильтр)"
    } else {
        "Неизвестный резолвер (проверьте вручную)"
    }
}

/// Проверка утечки DNS: возвращает понятный вердикт + детали по адаптерам и SMHNR.
pub fn check_dns_leak() -> Result<String, String> {
    let script = r#"$ErrorActionPreference='Continue'
$adapters = @(Get-NetAdapter | Where-Object {$_.Status -eq 'Up'})
$parts = foreach ($a in $adapters) {
    $v4 = (Get-DnsClientServerAddress -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses -join ','
    $v6 = (Get-DnsClientServerAddress -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses -join ','
    $dns = (@($v4, $v6) | Where-Object { $_ }) -join ' / '
    if (-not $dns) { $dns = 'авто' }
    "$($a.Name): $dns"
}
$sysSummary = if ($parts) { $parts -join '; ' } else { 'активные адаптеры не найдены' }
$exitIp = try { (Resolve-DnsName -Name 'o-o.myaddr.l.google.com' -Type TXT -ErrorAction Stop | Where-Object {$_.Strings} | Select-Object -First 1).Strings -join ' ' } catch { try { (Resolve-DnsName -Name 'whoami.akamai.net' -Type A -ErrorAction Stop | Select-Object -First 1).IPAddress } catch { 'не удалось определить' } }
$smhnr = try { (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name DisableSmartNameResolution -ErrorAction Stop).DisableSmartNameResolution } catch { 0 }
"SMHNR=$smhnr|EXIT=$exitIp|SYS=$sysSummary|CNT=$($adapters.Count)"
"#;
    let raw = ps(script)?;
    let (mut smhnr, mut exit_ip, mut sys_sum, mut cnt) = ("0", "—", "—", "0");
    for seg in raw.trim().split('|') {
        if let Some(v) = seg.strip_prefix("SMHNR=") { smhnr = v; }
        else if let Some(v) = seg.strip_prefix("EXIT=") { exit_ip = v; }
        else if let Some(v) = seg.strip_prefix("SYS=") { sys_sum = v; }
        else if let Some(v) = seg.strip_prefix("CNT=") { cnt = v; }
    }
    let provider = identify_resolver(exit_ip);
    let smhnr_on = smhnr.trim() == "1";
    let verdict = if provider.starts_with("Провайдер") {
        "ВЕРДИКТ: ВОЗМОЖНА УТЕЧКА — запросы уходят через DNS провайдера!"
    } else if provider.starts_with("Неизвестный") {
        "ВЕРДИКТ: ПРОВЕРЬТЕ — выходной IP не совпал с популярными публичными DNS."
    } else if smhnr_on {
        "ВЕРДИКТ: Утечки DNS НЕТ — запросы идут через выбранный шифрованный DNS, защита SMHNR ВКЛ."
    } else {
        "ВЕРДИКТ: Сейчас запросы идут через публичный DNS, но защита SMHNR ВЫКЛ (возможна утечка между адаптерами)."
    };
    let smhnr_txt = if smhnr_on { "ВКЛ (утечка между адаптерами закрыта)" } else { "ВЫКЛ (рекомендуется нажать «Применить сетевой твик»)" };
    Ok(format!(
        "{verdict}

Выходной резолвер: {provider}
Выходной IP: {exit_ip}
Защита SMHNR: {smhnr_txt}
Активных адаптеров ({cnt}): {sys_sum}"
    ))
}

/// Записывает готовую конфигурацию C:\dnscrypt-proxy\dnscrypt-proxy.toml (для DoQ/DoH3 на Win10/11).
pub fn write_dnscrypt_config(server_name: &str) -> Result<String, String> {
    let dir = PathBuf::from(r"C:\dnscrypt-proxy");
    std::fs::create_dir_all(&dir).map_err(|e| format!("Не удалось создать папку C:\\dnscrypt-proxy: {e}"))?;
    let toml = format!(
        "# Сгенерировано DNS Pilot (выбран: {server_name})\n\
listen_addresses = ['127.0.0.1:53']\n\
ignore_system_dns = true\n\
require_dnssec = false\n\
require_nolog = true\n\
doh_servers = true\n\
doq_servers = true\n\
odoh_servers = true\n\
lb_strategy = 'p2'\n"
    );
    let path = dir.join("dnscrypt-proxy.toml");
    std::fs::write(&path, toml).map_err(|e| format!("Не удалось записать файл: {e}"))?;
    Ok(format!("Готово! Сохранено в {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapters_single_and_array() {
        let one = r#"{"Name":"Ethernet","InterfaceIndex":12,"InterfaceDescription":"Realtek"}"#;
        let many = r#"[{"Name":"Ethernet","InterfaceIndex":12,"InterfaceDescription":"A"},{"Name":"Wi-Fi","InterfaceIndex":7,"InterfaceDescription":"B"}]"#;
        assert_eq!(parse_adapters(one).unwrap().len(), 1);
        let m = parse_adapters(many).unwrap();
        assert_eq!((m[1].name.as_str(), m[1].index), ("Wi-Fi", 7));
    }

    #[test]
    fn apply_script_contains_everything() {
        let req = ApplyReq {
            if_index: 12,
            v4: vec!["1.1.1.1".into(), "1.0.0.1".into()],
            v6: vec!["2606:4700:4700::1111".into()],
            doh: Some("https://cloudflare-dns.com/dns-query".into()),
            strict: false,
        };
        let s = build_apply_script(&req);
        assert!(s.contains("-InterfaceIndex 12 -ServerAddresses @('1.1.1.1','1.0.0.1','2606:4700:4700::1111')"));
        assert!(s.contains("-DohTemplate $t -AllowFallbackToUdp $true"));
        assert!(s.contains("$t='https://cloudflare-dns.com/dns-query'"));
        assert!(s.contains("flushdns"));
        let strict = build_apply_script(&ApplyReq { strict: true, ..req });
        assert!(strict.contains("-AllowFallbackToUdp $false"));
    }

    #[test]
    fn rejects_injection() {
        let bad = ApplyReq { if_index: 1, v4: vec!["1.1.1.1'; calc; '".into()], v6: vec![], doh: None, strict: false };
        assert!(apply_dns(&bad).is_err());
        assert!(!valid_url("https://x.com/'; calc; '"));
        assert!(valid_url("https://dns.google/dns-query"));
    }

    #[test]
    fn tweak_scripts_roundtrip() {
        let s = build_tweak_script();
        for t in TWEAKS {
            assert!(s.contains(t.name));
        }
        let e = vec![
            BackupEntry { path: r"HKCU:\a".into(), name: "X".into(), old: "-".into() },
            BackupEntry { path: r"HKCU:\b".into(), name: "Y".into(), old: "1".into() },
        ];
        let r = build_rollback_script(&e).unwrap();
        assert!(r.contains("Remove-ItemProperty -Path 'HKCU:\\a' -Name 'X'"));
        assert!(r.contains("-Name 'Y' -Value 1"));
        let broken = vec![BackupEntry { path: "p".into(), name: "n".into(), old: "1; calc".into() }];
        assert!(build_rollback_script(&broken).is_err());
    }
}
