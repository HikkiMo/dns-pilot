//! Встроенный список публичных, местных (по стране) и Smart DNS серверов.

#[derive(Clone, Debug)]
pub struct ServerInfo {
    pub name: String,
    /// Код страны оператора / серверов ("US", "CH", "DE", "CY", "CA", "SE", "EU", "RU", "TR").
    pub country: String,
    /// true — местный DNS провайдера (показывается/приоритизируется при совпадении страны).
    pub local_only: bool,
    pub v4: Vec<String>,
    pub v6: Vec<String>,
    /// Имя хоста для DNS-over-TLS (порт 853).
    pub dot: Option<String>,
    /// Шаблон URL для DNS-over-HTTPS (RFC 8484).
    pub doh: Option<String>,
    /// Адрес DNS-over-QUIC (UDP:853), если поддерживается.
    pub doq: Option<String>,
    /// Поддержка DNS-over-HTTP/3 (DoH3 поверх QUIC/UDP:443).
    pub doh3: bool,
    /// Поддержка Oblivious DoH (ODoH, RFC 9230).
    pub odoh: bool,
    pub note: String,
}

impl ServerInfo {
    /// Компактная строка современных протоколов для отдельной колонки в таблице.
    pub fn modern_protos(&self) -> String {
        let mut list = Vec::new();
        if self.doh3 { list.push("DoH3"); }
        if self.doq.is_some() { list.push("DoQ"); }
        if self.odoh { list.push("ODoH"); }
        if list.is_empty() { "—".into() } else { list.join(" · ") }
    }
}

struct Raw {
    name: &'static str,
    country: &'static str,
    local_only: bool,
    v4: &'static [&'static str],
    v6: &'static [&'static str],
    dot: Option<&'static str>,
    doh: Option<&'static str>,
    doq: Option<&'static str>,
    doh3: bool,
    odoh: bool,
    note: &'static str,
}

const BUILTIN: &[Raw] = &[
    // --- Global Public ---
    Raw { name: "Cloudflare", country: "US", local_only: false, v4: &["1.1.1.1", "1.0.0.1"], v6: &["2606:4700:4700::1111", "2606:4700:4700::1001"],
        dot: Some("one.one.one.one"), doh: Some("https://cloudflare-dns.com/dns-query"), doq: None, doh3: true, odoh: true,
        note: "Быстрый anycast, без фильтрации" },
    Raw { name: "Cloudflare Security", country: "US", local_only: false, v4: &["1.1.1.2", "1.0.0.2"], v6: &["2606:4700:4700::1112", "2606:4700:4700::1002"],
        dot: Some("security.cloudflare-dns.com"), doh: Some("https://security.cloudflare-dns.com/dns-query"), doq: None, doh3: true, odoh: false,
        note: "Блокирует вредоносные сайты и фишинг" },
    Raw { name: "Cloudflare Family", country: "US", local_only: false, v4: &["1.1.1.3", "1.0.0.3"], v6: &["2606:4700:4700::1113", "2606:4700:4700::1003"],
        dot: Some("family.cloudflare-dns.com"), doh: Some("https://family.cloudflare-dns.com/dns-query"), doq: None, doh3: true, odoh: false,
        note: "Вредоносные сайты + 18+" },
    Raw { name: "Google Public DNS", country: "US", local_only: false, v4: &["8.8.8.8", "8.8.4.4"], v6: &["2001:4860:4860::8888", "2001:4860:4860::8844"],
        dot: Some("dns.google"), doh: Some("https://dns.google/dns-query"), doq: None, doh3: true, odoh: false,
        note: "Стабильный глобальный anycast" },
    Raw { name: "Quad9", country: "CH", local_only: false, v4: &["9.9.9.9", "149.112.112.112"], v6: &["2620:fe::fe", "2620:fe::9"],
        dot: Some("dns.quad9.net"), doh: Some("https://dns.quad9.net/dns-query"), doq: None, doh3: false, odoh: false,
        note: "Швейцария, защита от malware, без логов IP" },
    Raw { name: "Quad9 + ECS", country: "CH", local_only: false, v4: &["9.9.9.11", "149.112.112.11"], v6: &["2620:fe::11", "2620:fe::fe:11"],
        dot: Some("dns11.quad9.net"), doh: Some("https://dns11.quad9.net/dns-query"), doq: None, doh3: false, odoh: false,
        note: "Защита + ECS (учитывает регион для CDN)" },
    Raw { name: "Quad9 без фильтра", country: "CH", local_only: false, v4: &["9.9.9.10", "149.112.112.10"], v6: &["2620:fe::10", "2620:fe::fe:10"],
        dot: Some("dns10.quad9.net"), doh: Some("https://dns10.quad9.net/dns-query"), doq: None, doh3: false, odoh: false,
        note: "Без блокировок" },
    Raw { name: "OpenDNS", country: "US", local_only: false, v4: &["208.67.222.222", "208.67.220.220"], v6: &["2620:119:35::35", "2620:119:53::53"],
        dot: None, doh: Some("https://doh.opendns.com/dns-query"), doq: None, doh3: false, odoh: false,
        note: "Cisco, защита от фишинга" },
    Raw { name: "OpenDNS FamilyShield", country: "US", local_only: false, v4: &["208.67.222.123", "208.67.220.123"], v6: &["2620:119:35::123", "2620:119:53::123"],
        dot: None, doh: Some("https://doh.familyshield.opendns.com/dns-query"), doq: None, doh3: false, odoh: false,
        note: "Cisco семейный фильтр" },
    Raw { name: "AdGuard DNS", country: "CY", local_only: false, v4: &["94.140.14.14", "94.140.15.15"], v6: &["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"],
        dot: Some("dns.adguard-dns.com"), doh: Some("https://dns.adguard-dns.com/dns-query"), doq: Some("quic://dns.adguard-dns.com"), doh3: true, odoh: false,
        note: "Блокирует рекламу и трекеры" },
    Raw { name: "AdGuard без фильтра", country: "CY", local_only: false, v4: &["94.140.14.140", "94.140.14.141"], v6: &["2a10:50c0::1:ff", "2a10:50c0::2:ff"],
        dot: Some("unfiltered.adguard-dns.com"), doh: Some("https://unfiltered.adguard-dns.com/dns-query"), doq: Some("quic://unfiltered.adguard-dns.com"), doh3: true, odoh: false,
        note: "Без блокировок" },
    Raw { name: "AdGuard Family", country: "CY", local_only: false, v4: &["94.140.14.15", "94.140.15.16"], v6: &["2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"],
        dot: Some("family.adguard-dns.com"), doh: Some("https://family.adguard-dns.com/dns-query"), doq: Some("quic://family.adguard-dns.com"), doh3: true, odoh: false,
        note: "Реклама + 18+" },
    Raw { name: "Control D", country: "CA", local_only: false, v4: &["76.76.2.0", "76.76.10.0"], v6: &["2606:1a40::", "2606:1a40:1::"],
        dot: Some("p0.freedns.controld.com"), doh: Some("https://freedns.controld.com/p0"), doq: Some("quic://p0.freedns.controld.com"), doh3: true, odoh: false,
        note: "Канада, без фильтрации и логов" },
    Raw { name: "Control D Malware", country: "CA", local_only: false, v4: &["76.76.2.1", "76.76.10.1"], v6: &["2606:1a40::1", "2606:1a40:1::1"],
        dot: Some("p1.freedns.controld.com"), doh: Some("https://freedns.controld.com/p1"), doq: Some("quic://p1.freedns.controld.com"), doh3: true, odoh: false,
        note: "Блокирует malware и фишинг" },
    Raw { name: "Control D Ads", country: "CA", local_only: false, v4: &["76.76.2.2", "76.76.10.2"], v6: &["2606:1a40::2", "2606:1a40:1::2"],
        dot: Some("p2.freedns.controld.com"), doh: Some("https://freedns.controld.com/p2"), doq: Some("quic://p2.freedns.controld.com"), doh3: true, odoh: false,
        note: "Реклама, трекеры и malware" },
    Raw { name: "Control D Family", country: "CA", local_only: false, v4: &["76.76.2.4", "76.76.10.4"], v6: &["2606:1a40::4", "2606:1a40:1::4"],
        dot: Some("family.freedns.controld.com"), doh: Some("https://freedns.controld.com/family"), doq: Some("quic://family.freedns.controld.com"), doh3: true, odoh: false,
        note: "Семейный фильтр Control D" },
    Raw { name: "CleanBrowsing Security", country: "US", local_only: false, v4: &["185.228.168.9", "185.228.169.9"], v6: &["2a0d:2a00:1::2", "2a0d:2a00:2::2"],
        dot: Some("security-filter-dns.cleanbrowsing.org"), doh: Some("https://doh.cleanbrowsing.org/doh/security-filter/"), doq: None, doh3: false, odoh: false,
        note: "Фишинг и вредоносные" },
    Raw { name: "CleanBrowsing Family", country: "US", local_only: false, v4: &["185.228.168.168", "185.228.169.168"], v6: &["2a0d:2a00:1::", "2a0d:2a00:2::"],
        dot: Some("family-filter-dns.cleanbrowsing.org"), doh: Some("https://doh.cleanbrowsing.org/doh/family-filter/"), doq: None, doh3: false, odoh: false,
        note: "Семейный фильтр" },
    Raw { name: "Mullvad", country: "SE", local_only: false, v4: &["194.242.2.2"], v6: &["2a07:e340::2"],
        dot: Some("dns.mullvad.net"), doh: Some("https://dns.mullvad.net/dns-query"), doq: None, doh3: false, odoh: false,
        note: "Швеция, без логов" },
    Raw { name: "Mullvad Adblock", country: "SE", local_only: false, v4: &["194.242.2.3"], v6: &["2a07:e340::3"],
        dot: Some("adblock.dns.mullvad.net"), doh: Some("https://adblock.dns.mullvad.net/dns-query"), doq: None, doh3: false, odoh: false,
        note: "Швеция, блокировка рекламы" },
    Raw { name: "NextDNS", country: "US", local_only: false, v4: &["45.90.28.0", "45.90.30.0"], v6: &["2a07:a8c0::", "2a07:a8c1::"],
        dot: Some("dns.nextdns.io"), doh: Some("https://dns.nextdns.io"), doq: Some("quic://dns.nextdns.io"), doh3: true, odoh: false,
        note: "Без личного конфига — без фильтров" },
    Raw { name: "DNS4EU Protective", country: "EU", local_only: false, v4: &["86.54.11.1"], v6: &["2a13:1001::86:54:11:1"],
        dot: None, doh: None, doq: None, doh3: false, odoh: false,
        note: "Европейский защитный DNS" },
    Raw { name: "DNS4EU без фильтра", country: "EU", local_only: false, v4: &["86.54.11.100", "86.54.11.200"], v6: &["2a13:1001::86:54:11:100", "2a13:1001::86:54:11:200"],
        dot: Some("unfiltered.joindns4.eu"), doh: Some("https://unfiltered.joindns4.eu/dns-query"), doq: None, doh3: false, odoh: false,
        note: "Европейский DNS без фильтров" },
    Raw { name: "dns0.eu", country: "EU", local_only: false, v4: &["193.110.81.0", "185.253.5.0"], v6: &["2a0f:fc80::", "2a0f:fc81::"],
        dot: Some("dns0.eu"), doh: Some("https://dns0.eu"), doq: None, doh3: false, odoh: false,
        note: "Европейский DNS" },
    Raw { name: "FFMUC München", country: "DE", local_only: false, v4: &["5.1.66.255", "185.150.99.255"], v6: &["2001:678:e68:f000::", "2001:678:ed0:f000::"],
        dot: Some("dot.ffmuc.net"), doh: Some("https://doh.ffmuc.net/dns-query"), doq: None, doh3: false, odoh: false,
        note: "Германия, некоммерческий" },
    Raw { name: "CIRA Canadian Shield", country: "CA", local_only: false, v4: &["149.112.121.20", "149.112.122.20"], v6: &["2620:10a:80bb::20", "2620:10a:80bc::20"],
        dot: Some("protected.canadianshield.cira.ca"), doh: None, doq: None, doh3: false, odoh: false,
        note: "Канада, защита от malware" },
    Raw { name: "DNS.SB", country: "DE", local_only: false, v4: &["185.222.222.222", "45.11.45.11"], v6: &["2a09::", "2a11::"],
        dot: Some("dot.sb"), doh: Some("https://doh.sb/dns-query"), doq: None, doh3: false, odoh: false,
        note: "Германия, no-log" },
    Raw { name: "Comodo Secure", country: "US", local_only: false, v4: &["8.26.56.26", "8.20.247.20"], v6: &[],
        dot: None, doh: None, doq: None, doh3: false, odoh: false,
        note: "Только обычный DNS" },
    Raw { name: "Verisign", country: "US", local_only: false, v4: &["64.6.64.6", "64.6.65.6"], v6: &["2620:74:1b::1:1", "2620:74:1c::2:2"],
        dot: None, doh: None, doq: None, doh3: false, odoh: false,
        note: "Только обычный DNS" },
    Raw { name: "Lumen Level3", country: "US", local_only: false, v4: &["4.2.2.1", "4.2.2.2"], v6: &[],
        dot: None, doh: None, doq: None, doh3: false, odoh: false,
        note: "Только обычный DNS" },
    // --- Россия (RU) ---
    Raw { name: "Yandex DNS", country: "RU", local_only: false, v4: &["77.88.8.8", "77.88.8.1"], v6: &["2a02:6b8::feed:0ff", "2a02:6b8:0:1::feed:0ff"],
        dot: Some("common.dot.dns.yandex.net"), doh: Some("https://common.dot.dns.yandex.net/dns-query"), doq: None, doh3: false, odoh: false,
        note: "Россия, базовый" },
    Raw { name: "Yandex DNS Safe", country: "RU", local_only: false, v4: &["77.88.8.88", "77.88.8.2"], v6: &["2a02:6b8::feed:bad", "2a02:6b8:0:1::feed:bad"],
        dot: Some("safe.dot.dns.yandex.net"), doh: None, doq: None, doh3: false, odoh: false,
        note: "Россия, защита от фишинга" },
    Raw { name: "НСДИ (MSK-IX)", country: "RU", local_only: true, v4: &["195.208.4.1", "195.208.5.1"], v6: &["2a0c:a9c7:8::1", "2a0c:a9c7:9::1"],
        dot: None, doh: None, doq: None, doh3: false, odoh: false,
        note: "Россия, национальная система доменных имён (MSK-IX)" },
    Raw { name: "МТС DNS", country: "RU", local_only: true, v4: &["213.87.2.88", "213.87.2.89"], v6: &[],
        dot: None, doh: None, doq: None, doh3: false, odoh: false,
        note: "Россия, МТС (Москва и ЦФО)" },
    Raw { name: "МТС DNS (регионы)", country: "RU", local_only: true, v4: &["212.188.4.10", "195.34.32.116"], v6: &[],
        dot: None, doh: None, doq: None, doh3: false, odoh: false,
        note: "Россия, МТС (Белгород / Ярославль / Рязань)" },
    // --- Азия (CN) публичные ---
    Raw { name: "AliDNS", country: "CN", local_only: false, v4: &["223.5.5.5", "223.6.6.6"], v6: &["2400:3200::1", "2400:3200:baba::1"],
        dot: Some("dns.alidns.com"), doh: Some("https://dns.alidns.com/dns-query"), doq: Some("quic://dns.alidns.com:853"), doh3: false, odoh: false,
        note: "Азия / Китай, крупный публичный резолвер" },
    Raw { name: "360 Secure DNS", country: "CN", local_only: false, v4: &["101.226.4.6", "218.30.118.6"], v6: &[],
        dot: Some("dot.360.cn"), doh: Some("https://doh.360.cn/dns-query"), doq: None, doh3: false, odoh: false,
        note: "Азия / Китай, публичный DNS" },
    // --- Türkiye (TR) local ISP DNS ---
    Raw { name: "Türk Telekom", country: "TR", local_only: true, v4: &["195.175.39.39", "195.175.39.40"], v6: &[],
        dot: None, doh: None, doq: None, doh3: false, odoh: false,
        note: "Турция, основной DNS провайдера" },
    Raw { name: "Türk Telekom Alt", country: "TR", local_only: true, v4: &["195.175.39.49", "195.175.39.50"], v6: &[],
        dot: None, doh: None, doq: None, doh3: false, odoh: false,
        note: "Турция, резервная пара TTNET" },
    Raw { name: "Turkcell Superonline", country: "TR", local_only: true, v4: &["213.74.0.1", "213.74.1.1"], v6: &[],
        dot: None, doh: None, doq: None, doh3: false, odoh: false,
        note: "Турция, обычно отвечает внутри сети Superonline" },
    Raw { name: "TurkNet", country: "TR", local_only: true, v4: &["193.192.98.8", "212.154.100.18"], v6: &[],
        dot: None, doh: None, doq: None, doh3: false, odoh: false,
        note: "Турция, DNS оператора TurkNet" },
    Raw { name: "Türksat Kablonet", country: "TR", local_only: true, v4: &["62.248.80.161", "62.248.80.162"], v6: &[],
        dot: None, doh: None, doq: None, doh3: false, odoh: false,
        note: "Турция, DNS сети Kablonet" },
    // --- Smart / Bypass DNS (clean names!) ---
    Raw { name: "Xbox DNS", country: "RU", local_only: false, v4: &["111.88.96.54", "111.88.96.55"], v6: &["2a00:ab00:1233:26::50", "2a00:ab00:1233:26::51"],
        dot: Some("xbox-dns.ru"), doh: Some("https://xbox-dns.ru/dns-query"), doq: None, doh3: false, odoh: false,
        note: "Smart DNS (xbox-dns.ru) для игр и сервисов" },
    Raw { name: "Comss.one DNS", country: "RU", local_only: false, v4: &[], v6: &[],
        dot: Some("dns.comss.one"), doh: Some("https://dns.comss.one/dns-query"), doq: Some("quic://dns.comss.one"), doh3: true, odoh: false,
        note: "Smart/Adblock DNS. AI-сервисы через него больше не работают." },
    Raw { name: "GeoHide DNS", country: "RU", local_only: false, v4: &[], v6: &[],
        dot: Some("dns.geohide.ru"), doh: Some("https://dns.geohide.ru:444/dns-query"), doq: None, doh3: false, odoh: false,
        note: "Smart DNS (порт DoH :444)" },
];

pub fn builtin() -> Vec<ServerInfo> {
    BUILTIN
        .iter()
        .map(|r| ServerInfo {
            name: r.name.to_string(),
            country: r.country.to_string(),
            local_only: r.local_only,
            v4: r.v4.iter().map(|s| s.to_string()).collect(),
            v6: r.v6.iter().map(|s| s.to_string()).collect(),
            dot: r.dot.map(str::to_string),
            doh: r.doh.map(str::to_string),
            doq: r.doq.map(str::to_string),
            doh3: r.doh3,
            odoh: r.odoh,
            note: r.note.to_string(),
        })
        .collect()
}

/// Определяет реальную страну пользователя (ISO-2):
/// 1) По IP через https://api.country.is/ (быстрый, без ключа)
/// 2) Fallback: числовой Windows GeoId (не зависит от языка интерфейса)
/// 3) Fallback: "WW" (глобальный режим без чужих локальных DNS)
pub fn detect_country_code() -> String {
    if let Ok(rt) = tokio::runtime::Runtime::new() {
        let found: Option<String> = rt.block_on(async {
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(2))
                .build()
                .ok()?;
            let resp = client.get("https://api.country.is/").send().await.ok()?;
            if !resp.status().is_success() {
                return None;
            }
            let text = resp.text().await.ok()?;
            let json: serde_json::Value = serde_json::from_str(&text).ok()?;
            let cc = json.get("country")?.as_str()?.trim().to_ascii_uppercase();
            if cc.len() == 2 && cc.chars().all(|c| c.is_ascii_alphabetic()) {
                Some(cc)
            } else {
                None
            }
        });
        if let Some(cc) = found {
            return cc;
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(o) = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", "(Get-WinHomeLocation).GeoId"])
            .output()
        {
            let txt = String::from_utf8_lossy(&o.stdout);
            if let Ok(gid) = txt.trim().parse::<u32>() {
                return match gid {
                    203 => "RU",
                    235 => "TR",
                    94 => "DE",
                    137 => "KZ",
                    241 => "UA",
                    29 => "BY",
                    244 => "US",
                    242 => "GB",
                    84 => "FR",
                    191 => "PL",
                    109 => "IT",
                    217 => "ES",
                    176 => "NL",
                    221 => "SE",
                    223 => "CH",
                    77 => "FI",
                    122 => "JP",
                    134 => "KR",
                    45 => "CN",
                    32 => "BR",
                    39 => "CA",
                    _ => "WW",
                }
                .to_string();
            }
        }
    }
    "WW".into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn all_addresses_parse() {
        for s in builtin() {
            for a in &s.v4 {
                a.parse::<Ipv4Addr>().unwrap_or_else(|_| panic!("{}: плохой IPv4 {a}", s.name));
            }
            for a in &s.v6 {
                a.parse::<Ipv6Addr>().unwrap_or_else(|_| panic!("{}: плохой IPv6 {a}", s.name));
            }
            if let Some(u) = &s.doh {
                assert!(u.starts_with("https://"), "{}: DoH без https", s.name);
            }
        }
    }
}
