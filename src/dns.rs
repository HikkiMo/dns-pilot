//! Минимальная реализация DNS-запросов: UDP, DoT (RFC 7858), DoH (RFC 8484).
//! Пакеты собираются вручную, чтобы не тянуть тяжёлые зависимости.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

pub const QTYPE_A: u16 = 1;

pub fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// Собирает DNS-запрос (рекурсия включена, EDNS0 с буфером 1232 байта).
pub fn build_query(domain: &str, qtype: u16, id: u16) -> Vec<u8> {
    let mut b = Vec::with_capacity(64);
    b.extend_from_slice(&id.to_be_bytes());
    b.extend_from_slice(&[0x01, 0x00]); // флаги: RD
    b.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 1]); // QD=1, AN=0, NS=0, AR=1
    for label in domain.trim_end_matches('.').split('.') {
        b.push(label.len() as u8);
        b.extend_from_slice(label.as_bytes());
    }
    b.push(0);
    b.extend_from_slice(&qtype.to_be_bytes());
    b.extend_from_slice(&[0, 1]); // класс IN
    // OPT-запись: имя=корень, тип=41, размер UDP=1232, ttl=0, rdlen=0
    b.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
    b
}

#[derive(Debug, Clone, Copy)]
pub struct Reply {
    pub id: u16,
    pub rcode: u8,
    pub answers: u16,
}

pub fn parse_reply(b: &[u8]) -> Option<Reply> {
    if b.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([b[2], b[3]]);
    if flags & 0x8000 == 0 {
        return None; // это не ответ
    }
    Some(Reply {
        id: u16::from_be_bytes([b[0], b[1]]),
        rcode: (flags & 0x000F) as u8,
        answers: u16::from_be_bytes([b[6], b[7]]),
    })
}

/// «Пинг» через время TCP-соединения (ICMP на Windows требует прав и часто режется).
/// Берётся медиана трёх замеров.
pub async fn tcp_ping(ip: IpAddr, port: u16, to: Duration) -> Option<f64> {
    let mut samples = Vec::new();
    for _ in 0..3 {
        let t = Instant::now();
        if let Ok(Ok(_)) = timeout(to, TcpStream::connect(SocketAddr::new(ip, port))).await {
            samples.push(ms(t.elapsed()));
        }
    }
    median(&mut samples)
}

pub fn median(v: &mut Vec<f64>) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = v.len();
    Some(if n % 2 == 1 { v[n / 2] } else { (v[n / 2 - 1] + v[n / 2]) / 2.0 })
}

/// Есть ли у провайдера рабочий IPv6 (быстрая проверка обычным DNS по UDP).
pub async fn ipv6_available() -> bool {
    for ip in ["2001:4860:4860::8888", "2606:4700:4700::1111"] {
        let ip: IpAddr = ip.parse().unwrap();
        let id = fastrand::u16(..);
        let pkt = build_query("google.com", QTYPE_A, id);
        let mut s = Session::Udp(ip);
        if let Ok(r) = s.query(&pkt, id, Duration::from_millis(1500)).await {
            if r.rcode == 0 {
                return true;
            }
        }
    }
    false
}

#[allow(deprecated)] // ring без постквантовых алгоритмов нам для теста DNS подходит
fn tls_config() -> Arc<rustls::ClientConfig> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        Arc::new(cfg)
    })
    .clone()
}

pub struct DotConn {
    stream: tokio_rustls::client::TlsStream<TcpStream>,
}

pub enum Session {
    Udp(IpAddr),
    Dot(DotConn),
    Doh { client: reqwest::Client, url: String },
}

impl Session {
    pub async fn dot(ip: IpAddr, host: &str, to: Duration) -> Result<Session, String> {
        let tcp = timeout(to, TcpStream::connect(SocketAddr::new(ip, 853)))
            .await
            .map_err(|_| "таймаут TCP:853".to_string())?
            .map_err(|e| format!("TCP:853 — {e}"))?;
        let _ = tcp.set_nodelay(true);
        let name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|e| format!("имя хоста: {e}"))?;
        let connector = tokio_rustls::TlsConnector::from(tls_config());
        let stream = timeout(to, connector.connect(name, tcp))
            .await
            .map_err(|_| "таймаут TLS".to_string())?
            .map_err(|e| format!("TLS — {e}"))?;
        Ok(Session::Dot(DotConn { stream }))
    }

    pub fn doh(ip: IpAddr, url: &str, to: Duration) -> Result<Session, String> {
        let parsed = reqwest::Url::parse(url).map_err(|e| format!("URL: {e}"))?;
        let host = parsed.host_str().ok_or("в URL нет хоста")?.to_string();
        let port = parsed.port().unwrap_or(443);
        // Фиксируем IP и порт сервера, чтобы тест не зависел от системного DNS.
        let client = reqwest::Client::builder()
            .resolve(&host, SocketAddr::new(ip, port))
            .no_proxy() // замер должен идти напрямую, а не через системный прокси
            .timeout(to)
            .pool_max_idle_per_host(1)
            .build()
            .map_err(|e| format!("HTTP-клиент: {e}"))?;
        Ok(Session::Doh { client, url: url.to_string() })
    }

    pub async fn query(&mut self, pkt: &[u8], id: u16, to: Duration) -> Result<Reply, String> {
        match self {
            Session::Udp(ip) => {
                let bind = if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
                let sock = UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
                sock.connect(SocketAddr::new(*ip, 53)).await.map_err(|e| e.to_string())?;
                sock.send(pkt).await.map_err(|e| e.to_string())?;
                let deadline = Instant::now() + to;
                let mut buf = [0u8; 4096];
                loop {
                    let left = deadline.saturating_duration_since(Instant::now());
                    let n = timeout(left, sock.recv(&mut buf))
                        .await
                        .map_err(|_| "таймаут".to_string())?
                        .map_err(|e| e.to_string())?;
                    if let Some(r) = parse_reply(&buf[..n]) {
                        if r.id == id {
                            return Ok(r);
                        }
                    }
                }
            }
            Session::Dot(c) => {
                let mut framed = Vec::with_capacity(pkt.len() + 2);
                framed.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
                framed.extend_from_slice(pkt);
                let body = timeout(to, async {
                    c.stream.write_all(&framed).await?;
                    c.stream.flush().await?;
                    let mut len = [0u8; 2];
                    c.stream.read_exact(&mut len).await?;
                    let mut body = vec![0u8; u16::from_be_bytes(len) as usize];
                    c.stream.read_exact(&mut body).await?;
                    Ok::<_, std::io::Error>(body)
                })
                .await
                .map_err(|_| "таймаут".to_string())?
                .map_err(|e| e.to_string())?;
                parse_reply(&body).filter(|r| r.id == id).ok_or_else(|| "битый ответ".to_string())
            }
            Session::Doh { client, url } => {
                let resp = client
                    .post(url.as_str())
                    .header("content-type", "application/dns-message")
                    .header("accept", "application/dns-message")
                    .body(pkt.to_vec())
                    .send()
                    .await
                    .map_err(|e| short_err(&e))?;
                if !resp.status().is_success() {
                    return Err(format!("HTTP {}", resp.status().as_u16()));
                }
                let bytes = resp.bytes().await.map_err(|e| short_err(&e))?;
                parse_reply(&bytes).filter(|r| r.id == id).ok_or_else(|| "битый ответ".to_string())
            }
        }
    }
}

fn short_err(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "таймаут".into()
    } else if e.is_connect() {
        "не удалось соединиться".into()
    } else {
        e.to_string().chars().take(80).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_roundtrip_shape() {
        let q = build_query("example.com", QTYPE_A, 0xBEEF);
        assert_eq!(&q[0..2], &[0xBE, 0xEF]);
        // 7example3com0
        assert_eq!(&q[12..25], b"\x07example\x03com\x00");
        assert_eq!(&q[25..29], &[0, 1, 0, 1]);
        assert_eq!(q.len(), 12 + 13 + 4 + 11);
    }

    #[test]
    fn parse_reply_flags() {
        let mut r = vec![0u8; 12];
        r[0] = 0x12;
        r[1] = 0x34;
        r[2] = 0x81; // QR + RD
        r[3] = 0x83; // RA + rcode 3
        r[7] = 2;
        let p = parse_reply(&r).unwrap();
        assert_eq!((p.id, p.rcode, p.answers), (0x1234, 3, 2));
        r[2] = 0x01; // не ответ
        assert!(parse_reply(&r).is_none());
    }

    #[test]
    fn median_works() {
        assert_eq!(median(&mut vec![3.0, 1.0, 2.0]), Some(2.0));
        assert_eq!(median(&mut vec![4.0, 1.0, 2.0, 3.0]), Some(2.5));
        assert_eq!(median(&mut vec![]), None);
    }
}

/// Пропускает DNS-имя (учитывая указатели сжатия 0xC0) и возвращает новую позицию.
fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumped = false;
    let mut saved = 0usize;
    for _ in 0..64 {
        if pos >= pkt.len() {
            return None;
        }
        let b = pkt[pos];
        if b == 0 {
            return Some(if jumped { saved } else { pos + 1 });
        }
        if (b & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            if !jumped {
                saved = pos + 2;
                jumped = true;
            }
            let ptr = (((b & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            pos = ptr;
        } else {
            pos += 1 + (b as usize);
        }
    }
    None
}

/// Разбирает секцию ответов и проверяет наличие SvcParamKey=5 (ech) в записи HTTPS (type 65).
fn parse_https_ech(pkt: &[u8]) -> (u16, bool) {
    if pkt.len() < 12 {
        return (0, false);
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = match skip_dns_name(pkt, pos) {
            Some(p) if p + 4 <= pkt.len() => p + 4,
            _ => return (ancount, false),
        };
    }
    let mut has_ech = false;
    for _ in 0..ancount {
        pos = match skip_dns_name(pkt, pos) {
            Some(p) => p,
            None => break,
        };
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        let rdata_start = pos + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > pkt.len() {
            break;
        }
        if rtype == 65 && rdlen >= 3 {
            // SVCB/HTTPS RDATA: SvcPriority (2) + TargetName + SvcParams...
            if let Some(mut p) = skip_dns_name(pkt, rdata_start + 2) {
                while p + 4 <= rdata_end {
                    let key = u16::from_be_bytes([pkt[p], pkt[p + 1]]);
                    let vlen = u16::from_be_bytes([pkt[p + 2], pkt[p + 3]]) as usize;
                    p += 4;
                    if p + vlen > rdata_end {
                        break;
                    }
                    if key == 5 && vlen > 0 {
                        has_ech = true;
                        break;
                    }
                    p += vlen;
                }
            }
        }
        pos = rdata_end;
    }
    (ancount, has_ech)
}

/// Проверяет поддержку DNSSEC (AD-флаг) и реального ECH-ключа в HTTPS-записи (type 65).
pub async fn check_dnssec_and_ech(doh_url: &str) -> Result<String, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(4))
        .build()
        .map_err(|e| e.to_string())?;
    let id = fastrand::u16(..);
    // Запрос HTTPS (type 65) для cloudflare.com с флагом AD=1 (RFC 6840) и EDNS DO=1 (0x8000).
    let mut pkt = build_query("cloudflare.com", 65, id);
    if pkt.len() >= 4 {
        pkt[3] |= 0x20; // AD request flag = 1
    }
    let n = pkt.len();
    if n >= 4 {
        pkt[n - 4] = 0x80; // DO bit = 1
    }
    let resp = client
        .post(doh_url)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(pkt)
        .send()
        .await
        .map_err(|e| format!("DoH-запрос не прошёл: {e}"))?;
    let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
    if bytes.len() < 12 {
        return Err("Слишком короткий DNS-ответ".into());
    }
    let flags = u16::from_be_bytes([bytes[2], bytes[3]]);
    let ad = (flags & 0x0020) != 0;
    let (answers, has_ech) = parse_https_ech(&bytes);
    Ok(format!(
        "DNSSEC (AD): {} | HTTPS-записей (SVCB): {} | ECH-ключ: {}",
        if ad { "ДА" } else { "нет" },
        answers,
        if has_ech { "ДА" } else { "нет" }
    ))
}
