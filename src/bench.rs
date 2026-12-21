//! Оркестрация теста: для каждой связки (сервер × протокол × IPv4/IPv6)
//! меряем ping, время соединения, скорость резолва, «холодный» резолв и подмену NXDOMAIN.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::dns::{build_query, ipv6_available, median, ms, tcp_ping, Session, QTYPE_A};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Proto {
    Udp,
    Dot,
    Doh,
}

impl Proto {
    pub fn label(self) -> &'static str {
        match self {
            Proto::Udp => "UDP",
            Proto::Dot => "DoT",
            Proto::Doh => "DoH",
        }
    }
    fn port(self) -> u16 {
        match self {
            Proto::Udp => 53,
            Proto::Dot => 853,
            Proto::Doh => 443,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub fn label(self) -> &'static str {
        match self {
            Family::V4 => "IPv4",
            Family::V6 => "IPv6",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Target {
    pub server: usize,
    pub name: String,
    pub proto: Proto,
    pub fam: Family,
    pub ip: IpAddr,
    pub dot_host: Option<String>,
    pub doh_url: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum State {
    #[default]
    Pending,
    Running,
    Done,
}

#[derive(Clone, Debug, Default)]
pub struct Outcome {
    pub state: State,
    /// TCP-пинг до сервера, мс
    pub ping_ms: Option<f64>,
    /// Время установки TLS (DoT) или первого запроса (DoH), мс
    pub connect_ms: Option<f64>,
    /// Медиана времени ответа на популярные домены, мс
    pub resolve_ms: Option<f64>,
    /// Время ответа на заведомо «свежий» (некэшированный) домен, мс
    pub uncached_ms: Option<f64>,
    pub ok: u32,
    pub total: u32,
    /// Сервер подменяет NXDOMAIN (отвечает адресом на несуществующий домен)
    pub hijack: bool,
    /// Домены, которые не ответили или вернули ошибку на проходе замера
    pub failed_domains: Vec<String>,
    pub error: Option<String>,
}

impl Outcome {
    /// Итоговый балл: меньше — лучше. Учитывает резолв, ping, потери и подмену ответов.
    pub fn score(&self) -> Option<f64> {
        let r = self.resolve_ms?;
        let ping = self.ping_ms.unwrap_or(r);
        let fail = if self.total > 0 { 1.0 - self.ok as f64 / self.total as f64 } else { 1.0 };
        let mut s = r + 0.5 * ping + 1000.0 * fail;
        if self.hijack {
            s += 500.0;
        }
        Some(s)
    }
}

pub enum Msg {
    Ipv6(bool),
    Started(usize),
    Done(usize, Outcome),
    Finished,
}

pub const DOMAINS: &[&str] = &[
    "google.com",
    "youtube.com",
    "twitch.tv",
    "discord.com",
    "steampowered.com",
    "github.com",
    "wikipedia.org",
    "microsoft.com",
    "amazon.com",
    "cloudflare.com",
];

fn random_label() -> String {
    (0..14).map(|_| (b'a' + fastrand::u8(0..26)) as char).collect()
}

async fn run_target(t: &Target, domains: &[&str]) -> Outcome {
    let to = Duration::from_millis(2000);
    let mut out = Outcome { state: State::Done, ..Default::default() };
    out.ping_ms = tcp_ping(t.ip, t.proto.port(), to).await;

    let opened = Instant::now();
    let mut session = match t.proto {
        Proto::Udp => Session::Udp(t.ip),
        Proto::Dot => match Session::dot(t.ip, t.dot_host.as_deref().unwrap_or(""), to).await {
            Ok(s) => {
                out.connect_ms = Some(ms(opened.elapsed()));
                s
            }
            Err(e) => {
                out.error = Some(e);
                return out;
            }
        },
        Proto::Doh => match Session::doh(t.ip, t.doh_url.as_deref().unwrap_or(""), to) {
            Ok(s) => s,
            Err(e) => {
                out.error = Some(e);
                return out;
            }
        },
    };

    // Для DoH первый запрос включает TCP+TLS+HTTP/2 — меряем его отдельно как «соединение».
    if t.proto == Proto::Doh {
        let pkt = build_query("google.com", QTYPE_A, 0);
        match session.query(&pkt, 0, to).await {
            Ok(_) => out.connect_ms = Some(ms(opened.elapsed())),
            Err(e) => {
                out.error = Some(e);
                return out;
            }
        }
    }

    let mut lat = Vec::new();
    let mut any_good = false;
    let mut consecutive_bad = 0;
    // Проход 0 — прогрев кэша резолвера (не учитывается), проход 1 — замер.
    for pass in 0..2 {
        for d in domains {
            let id = if t.proto == Proto::Doh { 0 } else { fastrand::u16(..) };
            let pkt = build_query(d, QTYPE_A, id);
            let start = Instant::now();
            let r = session.query(&pkt, id, to).await;
            let el = ms(start.elapsed());
            let good = matches!(&r, Ok(rep) if rep.rcode == 0 && rep.answers > 0);
            if pass == 1 {
                out.total += 1;
                if good {
                    out.ok += 1;
                    lat.push(el);
                } else {
                    out.failed_domains.push((*d).to_string());
                }
            }
            if good {
                any_good = true;
                consecutive_bad = 0;
            } else {
                consecutive_bad += 1;
                if consecutive_bad >= 3 && !any_good {
                    out.error = Some(match r {
                        Err(e) => e,
                        Ok(rep) => format!("ответ с кодом {}", rep.rcode),
                    });
                    return out;
                }
            }
        }
    }
    out.resolve_ms = median(&mut lat);

    // Несуществующий поддомен: заведомо не в кэше + проверка подмены NXDOMAIN.
    let mut unc = Vec::new();
    for _ in 0..2 {
        let id = if t.proto == Proto::Doh { 0 } else { fastrand::u16(..) };
        let name = format!("{}.example.com", random_label());
        let pkt = build_query(&name, QTYPE_A, id);
        let start = Instant::now();
        if let Ok(rep) = session.query(&pkt, id, Duration::from_millis(3000)).await {
            let el = ms(start.elapsed());
            if rep.rcode == 3 {
                unc.push(el);
            } else if rep.rcode == 0 && rep.answers > 0 {
                out.hijack = true;
                unc.push(el);
            }
        }
    }
    out.uncached_ms = median(&mut unc);
    out
}

pub fn spawn(
    ctx: eframe::egui::Context,
    targets: Vec<Target>,
    domain_count: usize,
    tx: Sender<Msg>,
    cancel: Arc<AtomicBool>,
) {
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(async move {
            let need_v6 = targets.iter().any(|t| t.fam == Family::V6);
            let v6 = if need_v6 { ipv6_available().await } else { false };
            let _ = tx.send(Msg::Ipv6(v6));
            ctx.request_repaint();

            let domains: Arc<Vec<&'static str>> =
                Arc::new(DOMAINS.iter().take(domain_count.clamp(3, DOMAINS.len())).cloned().collect());
            let sem = Arc::new(Semaphore::new(8));
            let mut set = JoinSet::new();
            for (i, t) in targets.into_iter().enumerate() {
                let (tx, ctx, sem, cancel, domains) =
                    (tx.clone(), ctx.clone(), sem.clone(), cancel.clone(), domains.clone());
                set.spawn(async move {
                    let _permit = sem.acquire_owned().await.ok();
                    if cancel.load(Ordering::Relaxed) {
                        return;
                    }
                    if t.fam == Family::V6 && !v6 {
                        let o = Outcome {
                            state: State::Done,
                            error: Some("у вашего провайдера нет рабочего IPv6".into()),
                            ..Default::default()
                        };
                        let _ = tx.send(Msg::Done(i, o));
                        ctx.request_repaint();
                        return;
                    }
                    let _ = tx.send(Msg::Started(i));
                    ctx.request_repaint();
                    let o = run_target(&t, &domains).await;
                    let _ = tx.send(Msg::Done(i, o));
                    ctx.request_repaint();
                });
            }
            while set.join_next().await.is_some() {}
            let _ = tx.send(Msg::Finished);
            ctx.request_repaint();
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    /// Поднимает заглушку DNS на 127.0.0.1:53 (нужны права на порт 53; иначе тест пропускается).
    /// Обычные домены → NOERROR + A-запись; `*.example.com` → NXDOMAIN (или A-запись, если включена подмена).
    #[tokio::test]
    async fn udp_flow_against_mock_server() {
        let Ok(sock) = tokio::net::UdpSocket::bind("127.0.0.1:53").await else {
            eprintln!("нет прав на порт 53 — тест пропущен");
            return;
        };
        let hijack = Arc::new(AtomicBool::new(false));
        let h = hijack.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                let req = &buf[..n];
                let mut p = 12;
                while req[p] != 0 {
                    p += req[p] as usize + 1;
                }
                let qend = p + 5;
                let is_nx = req[12..qend].windows(7).any(|w| w == b"example");
                let (rcode, an) = if is_nx && !h.load(Ordering::Relaxed) { (3u8, 0u8) } else { (0, 1) };
                let mut r = req[..qend].to_vec();
                r[2] = 0x81;
                r[3] = 0x80 | rcode;
                r[6] = 0;
                r[7] = an;
                r[8..12].copy_from_slice(&[0; 4]);
                if an == 1 {
                    r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
                }
                let _ = sock.send_to(&r, from).await;
            }
        });

        let t = Target {
            server: 0,
            name: "mock".into(),
            proto: Proto::Udp,
            fam: Family::V4,
            ip: "127.0.0.1".parse().unwrap(),
            dot_host: None,
            doh_url: None,
        };
        let o = run_target(&t, &["google.com", "twitch.tv", "vk.com"]).await;
        assert!(o.error.is_none(), "{:?}", o.error);
        assert_eq!((o.ok, o.total), (3, 3));
        assert!(o.resolve_ms.is_some() && o.uncached_ms.is_some());
        assert!(!o.hijack, "NXDOMAIN не должен считаться подменой");
        assert!(o.score().is_some());

        hijack.store(true, Ordering::Relaxed);
        let o = run_target(&t, &["google.com", "twitch.tv", "vk.com"]).await;
        assert!(o.hijack, "подмену NXDOMAIN нужно заметить");
        assert!(o.score().unwrap() > 500.0);
    }

    #[test]
    fn dead_server_is_ranked_last() {
        let dead = Outcome { state: State::Done, error: Some("таймаут".into()), ..Default::default() };
        let slow = Outcome { state: State::Done, resolve_ms: Some(300.0), ok: 10, total: 10, ..Default::default() };
        let fast = Outcome { state: State::Done, resolve_ms: Some(20.0), ping_ms: Some(10.0), ok: 10, total: 10, ..Default::default() };
        let lossy = Outcome { state: State::Done, resolve_ms: Some(20.0), ping_ms: Some(10.0), ok: 5, total: 10, ..Default::default() };
        assert!(dead.score().is_none());
        assert!(fast.score().unwrap() < slow.score().unwrap());
        assert!(lossy.score().unwrap() > slow.score().unwrap(), "потери пакетов должны сильно штрафоваться");
    }
}
