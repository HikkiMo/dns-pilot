// В релизе под Windows не показываем консольное окно.
#![cfg_attr(all(not(debug_assertions), windows), windows_subsystem = "windows")]

mod bench;
mod dns;
mod servers;
mod sys;

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::Instant;

use bench::{Family, Msg, Outcome, Proto, State, Target, DOMAINS};
use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};
use servers::ServerInfo;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Bench,
    Win10NoDoh,
    ProtocolsAndRouter,
    AiHelper,
}

enum SysMsg {
    Adapters(Result<Vec<sys::Adapter>, String>),
    Admin(bool),
    SystemDns(Vec<String>),
    Result { ok: bool, text: String },
    Popup { ok: bool, title: String, text: String },
    AiReply(Result<String, String>),
}

struct ServerRow {
    server_idx: usize,
    name: String,
    country: String,
    udp_idx: Option<usize>,
    dot_idx: Option<usize>,
    doh_idx: Option<usize>,
    best_ping: Option<f64>,
    best_cold: Option<f64>,
    best_ok: u32,
    best_total: u32,
    best_score: Option<f64>,
    best_target_idx: Option<usize>,
    hijack: bool,
    err: Option<String>,
}

struct App {
    servers: Vec<ServerInfo>,
    run_servers: Vec<ServerInfo>,

    use_v4: bool,
    use_v6: bool,
    use_udp: bool,
    use_dot: bool,
    use_doh: bool,
    domain_count: usize,

    custom_ip: String,
    custom_dot: String,
    custom_doh: String,

    targets: Vec<Target>,
    results: Vec<Outcome>,
    running: bool,
    done: usize,
    rx: Option<Receiver<Msg>>,
    cancel: Arc<AtomicBool>,
    v6_ok: Option<bool>,
    started_at: Option<Instant>,
    selected_server_idx: Option<usize>,

    adapters: Vec<sys::Adapter>,
    adapter_sel: usize,
    is_admin: Option<bool>,
    system_dns: Vec<String>,
    ap_v4: bool,
    ap_v6: bool,
    ap_doh: bool,
    ap_strict: bool,
    sys_tx: Sender<SysMsg>,
    sys_rx: Receiver<SysMsg>,
    sys_busy: bool,

    log: Vec<(bool, String)>,
    autostart: bool,
    tab: ActiveTab,
    user_country: String,

    // AI helper (BYOK OpenAI-compatible API or local Ollama)
    ai_endpoint: String,
    ai_model: String,
    ai_key: String,
    ai_prompt: String,
    ai_reply: String,
    ai_busy: bool,

    popup_open: bool,
    popup_ok: bool,
    popup_title: String,
    popup_text: String,
    isp_blocked_udp: Vec<String>,
    dns_intercepted: bool,
}

fn main() -> eframe::Result {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("DNS Pilot — выбор лучшего DNS")
            .with_inner_size([1400.0, 820.0])
            .with_min_inner_size([1060.0, 640.0]),
        ..Default::default()
    };
    eframe::run_native("DNS Pilot", options, Box::new(|cc| Ok(Box::new(App::new(cc)))))
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        // Высококонтрастная тёмная тема и более крупный читаемый шрифт.
        cc.egui_ctx.set_pixels_per_point(1.15);
        cc.egui_ctx.set_theme(egui::Theme::Dark);
        // Подгружаем системный шрифт Windows, чтобы кириллица и цифры были чёткими, а не тонкими.
        #[cfg(target_os = "windows")]
        {
            for path in [r"C:\Windows\Fonts\seguisb.ttf", r"C:\Windows\Fonts\segoeui.ttf", r"C:\Windows\Fonts\arial.ttf"] {
                if let Ok(bytes) = std::fs::read(path) {
                    let mut fonts = egui::FontDefinitions::default();
                    fonts.font_data.insert("win_ui".to_owned(), Arc::new(egui::FontData::from_owned(bytes)));
                    fonts.families.entry(egui::FontFamily::Proportional).or_default().insert(0, "win_ui".to_owned());
                    fonts.families.entry(egui::FontFamily::Monospace).or_default().insert(0, "win_ui".to_owned());
                    cc.egui_ctx.set_fonts(fonts);
                    break;
                }
            }
        }
        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = Color32::from_rgb(18, 22, 30);
        visuals.window_fill = Color32::from_rgb(24, 29, 39);
        visuals.override_text_color = Some(Color32::from_rgb(235, 240, 248));
        cc.egui_ctx.set_visuals(visuals);

        for theme in [egui::Theme::Dark, egui::Theme::Light] {
            cc.egui_ctx.style_mut_of(theme, |s| {
                s.interaction.tooltip_delay = 0.45;
                if let Some(body) = s.text_styles.get_mut(&egui::TextStyle::Body) {
                    body.size = 14.0;
                }
                if let Some(btn) = s.text_styles.get_mut(&egui::TextStyle::Button) {
                    btn.size = 13.5;
                }
                if let Some(small) = s.text_styles.get_mut(&egui::TextStyle::Small) {
                    small.size = 12.0;
                }
                if let Some(head) = s.text_styles.get_mut(&egui::TextStyle::Heading) {
                    head.size = 18.0;
                }
            });
        }

        let (sys_tx, sys_rx) = mpsc::channel();
        {
            let tx = sys_tx.clone();
            let ctx = cc.egui_ctx.clone();
            std::thread::spawn(move || {
                let _ = tx.send(SysMsg::Admin(sys::is_admin()));
                let _ = tx.send(SysMsg::Adapters(sys::list_adapters()));
                let _ = tx.send(SysMsg::SystemDns(sys::system_dns()));
                ctx.request_repaint();
            });
        }

        App {
            servers: servers::builtin(),
            run_servers: vec![],
            use_v4: true,
            use_v6: true,
            use_udp: true,
            use_dot: true,
            use_doh: true,
            domain_count: 8,
            custom_ip: String::new(),
            custom_dot: String::new(),
            custom_doh: String::new(),
            targets: vec![],
            results: vec![],
            running: false,
            done: 0,
            rx: None,
            cancel: Arc::new(AtomicBool::new(false)),
            v6_ok: None,
            started_at: None,
            selected_server_idx: None,
            adapters: vec![],
            adapter_sel: 0,
            is_admin: None,
            system_dns: vec![],
            ap_v4: true,
            ap_v6: true,
            ap_doh: true,
            ap_strict: false,
            sys_tx,
            sys_rx,
            sys_busy: false,
            log: vec![(true, "Готово к работе. Нажмите «Начать тест».".into())],
            autostart: std::env::args().any(|a| a == "--autostart"),
            tab: ActiveTab::Bench,
            user_country: servers::detect_country_code(),
            ai_endpoint: "http://127.0.0.1:11434/v1/chat/completions".into(),
            ai_model: "llama3.2".into(),
            ai_key: String::new(),
            ai_prompt: "Посоветуй лучший DNS из результатов для игр и приватности, и какие новые надёжные DoH/DoT серверы стоит добавить.".into(),
            ai_reply: String::new(),
            ai_busy: false,
            popup_open: false,
            popup_ok: true,
            popup_title: String::new(),
            popup_text: String::new(),
            isp_blocked_udp: Vec::new(),
            dns_intercepted: false,
        }
    }

    fn say(&mut self, ok: bool, text: impl Into<String>) {
        self.log.push((ok, text.into()));
        if self.log.len() > 50 {
            self.log.remove(0);
        }
    }

    fn start(&mut self, ctx: &egui::Context) {
        let uc = self.user_country.clone();
        let mut list: Vec<ServerInfo> = self
            .servers
            .iter()
            .filter(|s| !s.local_only || s.country == uc)
            .cloned()
            .collect();
        if !self.system_dns.is_empty() {
            list.insert(
                0,
                ServerInfo {
                    name: "Текущий DNS (в системе)".into(),
                    country: self.user_country.clone(),
                    local_only: true,
                    v4: self.system_dns.iter().filter(|a| a.parse::<IpAddr>().map_or(false, |i| i.is_ipv4())).take(2).cloned().collect(),
                    v6: vec![],
                    dot: None,
                    doh: None,
                    doq: None,
                    doh3: false,
                    odoh: false,
                    note: "Для сравнения с вашими текущими настройками".into(),
                },
            );
        }
        let mut targets = Vec::new();
        for (si, s) in list.iter().enumerate() {
            for fam in [Family::V4, Family::V6] {
                if (fam == Family::V4 && !self.use_v4) || (fam == Family::V6 && !self.use_v6) {
                    continue;
                }
                let addrs = if fam == Family::V4 { &s.v4 } else { &s.v6 };
                let Some(ip) = addrs.first().and_then(|a| a.parse::<IpAddr>().ok()) else { continue };
                let mk = |proto| Target {
                    server: si,
                    name: s.name.clone(),
                    proto,
                    fam,
                    ip,
                    dot_host: s.dot.clone(),
                    doh_url: s.doh.clone(),
                };
                if self.use_udp { targets.push(mk(Proto::Udp)); }
                if self.use_dot && s.dot.is_some() { targets.push(mk(Proto::Dot)); }
                if self.use_doh && s.doh.is_some() { targets.push(mk(Proto::Doh)); }
            }
        }
        if targets.is_empty() {
            self.say(false, "Нечего тестировать: включите хотя бы один протокол и IPv4/IPv6.");
            return;
        }
        self.run_servers = list;
        self.results = vec![Outcome::default(); targets.len()];
        self.targets = targets.clone();
        self.selected_server_idx = None;
        self.done = 0;
        self.v6_ok = None;
        self.isp_blocked_udp.clear();
        self.dns_intercepted = false;
        self.running = true;
        self.started_at = Some(Instant::now());
        self.cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        bench::spawn(ctx.clone(), targets, self.domain_count, tx, self.cancel.clone());
        self.say(true, format!("Тест запущен: {} проверок…", self.targets.len()));
    }

    fn poll(&mut self) {
        let msgs: Vec<Msg> = self.rx.as_ref().map(|rx| rx.try_iter().collect()).unwrap_or_default();
        for m in msgs {
            match m {
                Msg::Ipv6(b) => self.v6_ok = Some(b),
                Msg::Started(i) => {
                    if let Some(r) = self.results.get_mut(i) { r.state = State::Running; }
                }
                Msg::Done(i, o) => {
                    if let Some(r) = self.results.get_mut(i) {
                        *r = o;
                        self.done += 1;
                    }
                }
                Msg::Finished => {
                    self.running = false;
                    self.rx = None;
                    self.on_finished();
                }
            }
        }
        while let Ok(m) = self.sys_rx.try_recv() {
            match m {
                SysMsg::Admin(a) => self.is_admin = Some(a),
                SysMsg::Adapters(Ok(a)) => {
                    self.adapters = a;
                    self.adapter_sel = 0;
                }
                SysMsg::Adapters(Err(_)) => {}
                SysMsg::SystemDns(d) => self.system_dns = d,
                SysMsg::Result { ok, text } => {
                    self.sys_busy = false;
                    self.say(ok, text);
                }
                SysMsg::Popup { ok, title, text } => {
                    self.sys_busy = false;
                    self.say(ok, format!("{title}: {}", text.lines().next().unwrap_or(&text)));
                    self.popup_open = true;
                    self.popup_ok = ok;
                    self.popup_title = title;
                    self.popup_text = text;
                }
                SysMsg::AiReply(res) => {
                    self.ai_busy = false;
                    match res {
                        Ok(txt) => self.ai_reply = txt,
                        Err(e) => self.ai_reply = format!("Ошибка ИИ: {e}"),
                    }
                }
            }
        }
    }

    fn grouped_rows(&self) -> Vec<ServerRow> {
        let mut map: BTreeMap<usize, ServerRow> = BTreeMap::new();
        for (i, t) in self.targets.iter().enumerate() {
            let r = &self.results[i];
            let sinfo = self.run_servers.get(t.server);
            let entry = map.entry(t.server).or_insert_with(|| ServerRow {
                server_idx: t.server,
                name: t.name.clone(),
                country: sinfo.map(|s| s.country.clone()).unwrap_or_else(|| "—".into()),
                udp_idx: None,
                dot_idx: None,
                doh_idx: None,
                best_ping: None,
                best_cold: None,
                best_ok: 0,
                best_total: 0,
                best_score: None,
                best_target_idx: None,
                hijack: false,
                err: None,
            });
            let is_better = |cur_idx: Option<usize>, cand: &Outcome| -> bool {
                let Some(ci) = cur_idx else { return true; };
                match (cand.score(), self.results[ci].score()) {
                    (Some(ns), Some(os)) => ns < os,
                    (Some(_), None) => true,
                    _ => false,
                }
            };
            match t.proto {
                Proto::Udp => if is_better(entry.udp_idx, r) { entry.udp_idx = Some(i); },
                Proto::Dot => if is_better(entry.dot_idx, r) { entry.dot_idx = Some(i); },
                Proto::Doh => if is_better(entry.doh_idx, r) { entry.doh_idx = Some(i); },
            }
            if let Some(sc) = r.score() {
                if entry.best_score.map_or(true, |cur| sc < cur) {
                    entry.best_score = Some(sc);
                    entry.best_target_idx = Some(i);
                    entry.best_ok = r.ok;
                    entry.best_total = r.total;
                }
            }
            if let Some(p) = r.ping_ms {
                entry.best_ping = Some(entry.best_ping.map_or(p, |cur| cur.min(p)));
            }
            if let Some(c) = r.uncached_ms {
                entry.best_cold = Some(entry.best_cold.map_or(c, |cur| cur.min(c)));
            }
            if r.hijack { entry.hijack = true; }
            if entry.err.is_none() { entry.err = r.error.clone(); }
        }
        let mut rows: Vec<ServerRow> = map.into_values().collect();
        let rank_key = |row: &ServerRow| -> f64 {
            let sinfo = self.run_servers.get(row.server_idx);
            let is_local = sinfo.map(|s| s.local_only).unwrap_or(false);
            let enc_best = [row.dot_idx, row.doh_idx]
                .into_iter()
                .flatten()
                .filter_map(|i| self.results.get(i).and_then(|o| o.score()))
                .fold(None, |acc: Option<f64>, s| Some(acc.map_or(s, |cur| cur.min(s))));
            let has_enc_ok = enc_best.is_some();
            // Если есть рабочий DoH/DoT — ранжируем по нему, а не по открытому UDP.
            let Some(base_score) = enc_best.or(row.best_score) else { return 999_999.0; };
            let any_loss = [row.udp_idx, row.dot_idx, row.doh_idx]
                .into_iter()
                .flatten()
                .any(|i| self.results.get(i).map_or(false, |o| o.total > 0 && o.ok < o.total));
            let mut pen = 0.0;
            // Местный DNS провайдера и открытый UDP-only не ставим на 1-е место.
            if is_local { pen += 180.0; }
            if !has_enc_ok { pen += 90.0; }
            if row.hijack { pen += 500.0; }
            if any_loss { pen += 40.0; }
            if has_enc_ok && sinfo.map(|s| s.doh3).unwrap_or(false) { pen -= 4.0; }
            if has_enc_ok && sinfo.map(|s| s.doq.is_some()).unwrap_or(false) { pen -= 3.0; }
            base_score + pen
        };
        rows.sort_by(|a, b| {
            rank_key(a).partial_cmp(&rank_key(b)).unwrap_or(std::cmp::Ordering::Equal)
        });
        rows
    }

    fn detect_isp_blocked_udp(&self) -> Vec<String> {
        let mut udp_total = 0usize;
        let mut udp_fails: BTreeMap<String, usize> = BTreeMap::new();
        let mut enc_fails: BTreeMap<String, usize> = BTreeMap::new();
        let mut enc_total = 0usize;
        for (i, t) in self.targets.iter().enumerate() {
            let Some(res) = self.results.get(i) else { continue; };
            if res.total == 0 { continue; }
            let is_local = self.run_servers.get(t.server).map(|s| s.local_only).unwrap_or(false);
            if t.proto == Proto::Udp && !is_local {
                udp_total += 1;
                for d in &res.failed_domains {
                    *udp_fails.entry(d.clone()).or_insert(0) += 1;
                }
            } else if matches!(t.proto, Proto::Dot | Proto::Doh) {
                enc_total += 1;
                for d in &res.failed_domains {
                    *enc_fails.entry(d.clone()).or_insert(0) += 1;
                }
            }
        }
        if udp_total < 4 {
            return vec![];
        }
        let mut blocked = Vec::new();
        for (dom, cnt) in udp_fails {
            let enc_cnt = enc_fails.get(&dom).copied().unwrap_or(0);
            // Если >= 60% внешних UDP-серверов не ответили на один и тот же домен,
            // а по DoT/DoH этот домен проходит почти везде (< 25% сбоев) — это фильтр провайдера на порту 53.
            let udp_ratio = cnt as f64 / udp_total as f64;
            let enc_ratio = if enc_total > 0 { enc_cnt as f64 / enc_total as f64 } else { 0.0 };
            if udp_ratio >= 0.6 && enc_ratio < 0.25 {
                blocked.push(dom);
            }
        }
        blocked
    }

    fn detect_dns_intercept(&self) -> bool {
        let mut fast_ext_udp = 0usize;
        for (i, t) in self.targets.iter().enumerate() {
            if t.proto != Proto::Udp { continue; }
            let Some(s) = self.run_servers.get(t.server) else { continue; };
            if s.local_only || s.country == self.user_country { continue; }
            if let Some(ms) = self.results.get(i).and_then(|o| o.resolve_ms) {
                if ms <= 2.5 {
                    fast_ext_udp += 1;
                }
            }
        }
        fast_ext_udp >= 3
    }

    fn on_finished(&mut self) {
        let secs = self.started_at.map(|t| t.elapsed().as_secs()).unwrap_or(0);
        self.isp_blocked_udp = self.detect_isp_blocked_udp();
        self.dns_intercepted = self.detect_dns_intercept();
        let rows = self.grouped_rows();
        if let Some(best) = rows.first().filter(|r| r.best_score.is_some()) {
            self.selected_server_idx = Some(best.server_idx);
            self.say(true, format!("Готово за {secs} с. Лучший: {} [{}] — ping {:.0} мс.", best.name, best.country, best.best_ping.unwrap_or(0.0)));
        } else {
            self.say(false, format!("Готово за {secs} с, но ни один сервер не ответил."));
        }
    }

    fn add_custom(&mut self) {
        let ip = self.custom_ip.trim().to_string();
        let Ok(parsed) = ip.parse::<IpAddr>() else {
            self.say(false, "Введите корректный IPv4 или IPv6 адрес.");
            return;
        };
        let dot = Some(self.custom_dot.trim().to_string()).filter(|s| !s.is_empty());
        let doh = Some(self.custom_doh.trim().to_string()).filter(|s| !s.is_empty());
        if let Some(u) = &doh {
            if !u.starts_with("https://") {
                self.say(false, "DoH-адрес должен начинаться с https://");
                return;
            }
        }
        let (v4, v6) = if parsed.is_ipv4() { (vec![ip.clone()], vec![]) } else { (vec![], vec![ip.clone()]) };
        self.servers.push(ServerInfo {
            name: format!("Свой: {ip}"),
            country: "MY".into(),
            local_only: false,
            v4, v6, dot, doh,
            doq: None, doh3: false, odoh: false,
            note: "Добавлен вручную".into(),
        });
        self.custom_ip.clear();
        self.custom_dot.clear();
        self.custom_doh.clear();
        self.say(true, format!("Сервер {ip} добавлен. Запустите тест заново."));
    }

    fn run_sys<F>(&mut self, ctx: &egui::Context, f: F)
    where
        F: FnOnce() -> Result<String, String> + Send + 'static,
    {
        self.sys_busy = true;
        let tx = self.sys_tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let msg = match f() {
                Ok(text) => SysMsg::Result { ok: true, text },
                Err(text) => SysMsg::Result { ok: false, text },
            };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
    }

    fn run_sys_popup<F>(&mut self, ctx: &egui::Context, title: &str, f: F)
    where
        F: FnOnce() -> Result<String, String> + Send + 'static,
    {
        self.sys_busy = true;
        let tx = self.sys_tx.clone();
        let ctx = ctx.clone();
        let title = title.to_string();
        std::thread::spawn(move || {
            let msg = match f() {
                Ok(text) => SysMsg::Popup { ok: true, title, text },
                Err(text) => SysMsg::Popup { ok: false, title, text },
            };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
    }

    fn ask_ai(&mut self, ctx: &egui::Context) {
        self.ai_busy = true;
        self.ai_reply = "Запрашиваю ответ ИИ...".into();
        let tx = self.sys_tx.clone();
        let ctx = ctx.clone();
        let endpoint = self.ai_endpoint.trim().to_string();
        let model = self.ai_model.trim().to_string();
        let key = self.ai_key.trim().to_string();
        let top_summary: String = self.grouped_rows().iter().take(8).map(|r| {
            let u = r.udp_idx.and_then(|i| self.results[i].resolve_ms).map(|v| format!("{v:.0}мс")).unwrap_or("-".into());
            let t = r.dot_idx.and_then(|i| self.results[i].resolve_ms).map(|v| format!("{v:.0}мс")).unwrap_or("-".into());
            let h = r.doh_idx.and_then(|i| self.results[i].resolve_ms).map(|v| format!("{v:.0}мс")).unwrap_or("-".into());
            format!("{} [{}]: UDP={u}, DoT={t}, DoH={h}", r.name, r.country)
        }).collect::<Vec<_>>().join("\n");
        let user_msg = format!("Регион пользователя: {}\nРезультаты теста DNS:\n{}\n\nВопрос: {}", self.user_country, top_summary, self.ai_prompt);

        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            let res = rt.block_on(async move {
                let client = reqwest::Client::new();
                let body = serde_json::json!({
                    "model": model,
                    "messages": [
                        {"role": "system", "content": "Ты сетевой эксперт по DNS. Отвечай кратко и по делу на русском языке."},
                        {"role": "user", "content": user_msg}
                    ]
                });
                let mut req = client.post(&endpoint).body(body.to_string()).header("content-type", "application/json");
                if !key.is_empty() {
                    req = req.header("authorization", format!("Bearer {key}"));
                }
                let resp = req.send().await.map_err(|e| e.to_string())?;
                let txt = resp.text().await.map_err(|e| e.to_string())?;
                let v: serde_json::Value = serde_json::from_str(&txt).map_err(|e| format!("Некорректный JSON: {e} ({txt})"))?;
                if let Some(content) = v["choices"][0]["message"]["content"].as_str() {
                    Ok(content.to_string())
                } else {
                    Err(format!("Ответ без choices[0].message.content: {txt}"))
                }
            });
            let _ = tx.send(SysMsg::AiReply(res));
            ctx.request_repaint();
        });
    }

    fn selected_server(&self) -> Option<&ServerInfo> {
        let idx = self.selected_server_idx?;
        self.run_servers.get(idx).or_else(|| self.servers.get(idx))
    }
}

fn ms_color(v: f64) -> Color32 {
    if v < 30.0 {
        Color32::from_rgb(95, 225, 130)
    } else if v < 85.0 {
        Color32::from_rgb(250, 210, 90)
    } else {
        Color32::from_rgb(245, 115, 105)
    }
}

fn proto_cell_text(res: Option<&Outcome>) -> RichText {
    match res {
        None => RichText::new("—").color(Color32::from_rgb(105, 115, 130)),
        Some(r) if r.state != State::Done => RichText::new("…").color(Color32::from_rgb(160, 175, 195)),
        Some(r) => match r.resolve_ms {
            Some(ms) => RichText::new(format!("{ms:.0} мс")).color(ms_color(ms)).strong(),
            None => RichText::new("ERR").color(Color32::from_rgb(245, 110, 100)).strong(),
        },
    }
}


fn row_verdict(r: &ServerRow, sinfo: Option<&ServerInfo>, results: &[Outcome], blocked_udp: &BTreeSet<String>) -> (String, Color32) {
    if r.hijack {
        return ("Не реком.: подмена NXDOMAIN".into(), Color32::from_rgb(250, 125, 110));
    }
    if let Some(e) = &r.err {
        if r.best_score.is_none() {
            return (format!("Ошибка: {e}"), Color32::from_rgb(250, 125, 110));
        }
    }
    let is_local = sinfo.map(|s| s.local_only).unwrap_or(false);
    let has_enc = sinfo.map(|s| s.doh.is_some() || s.dot.is_some()).unwrap_or(false);
    let best_enc_ms = [r.dot_idx, r.doh_idx]
        .into_iter()
        .flatten()
        .filter_map(|i| results.get(i).and_then(|o| o.resolve_ms))
        .reduce(f64::min);
    let is_smart = sinfo.map(|s| s.name.contains("Xbox") || s.name.contains("Comss") || s.name.contains("GeoHide")).unwrap_or(false);

    if is_local {
        return ("Не реком.: DNS провайдера (видит запросы)".into(), Color32::from_rgb(250, 195, 90));
    }
    if is_smart {
        return ("Smart DNS (для обхода / игр)".into(), Color32::from_rgb(125, 200, 255));
    }
    if !has_enc {
        return ("Осторожно: только UDP (без шифрования)".into(), Color32::from_rgb(250, 195, 90));
    }
    let udp_ok = r.udp_idx.and_then(|i| results.get(i)).and_then(|o| o.resolve_ms).is_some();
    let dot_err = r.dot_idx.and_then(|i| results.get(i)).map_or(false, |o| o.state == State::Done && o.resolve_ms.is_none());
    let doh_err = r.doh_idx.and_then(|i| results.get(i)).map_or(false, |o| o.state == State::Done && o.resolve_ms.is_none());
    let both_or_only_enc_err = (r.dot_idx.is_none() || dot_err) && (r.doh_idx.is_none() || doh_err) && (dot_err || doh_err);
    if udp_ok && both_or_only_enc_err {
        return ("Ограничен у провайдера (DoT/DoH)".into(), Color32::from_rgb(250, 130, 115));
    }
    let has_real_loss = [r.udp_idx, r.dot_idx, r.doh_idx]
        .into_iter()
        .flatten()
        .filter_map(|i| results.get(i))
        .any(|o| {
            o.failed_domains.iter().any(|d| !blocked_udp.contains(d))
                || (o.total > 0 && o.ok < o.total && o.failed_domains.is_empty())
        });
    if has_real_loss {
        return ("Сбои: есть потери ответов".into(), Color32::from_rgb(250, 145, 110));
    }
    if let Some(ms) = best_enc_ms {
        if ms <= 35.0 {
            return ("Рекомендуем: быстрый + шифрование".into(), Color32::from_rgb(100, 230, 145));
        } else if ms >= 90.0 {
            return ("Не реком.: долгое подключение / пинг".into(), Color32::from_rgb(250, 160, 100));
        }
    }
    ("Норм.: шифрованный DNS".into(), Color32::from_rgb(180, 210, 240))
}

fn country_color(code: &str) -> Color32 {
    match code {
        "TR" => Color32::from_rgb(255, 105, 105),
        "US" => Color32::from_rgb(110, 180, 255),
        "DE" => Color32::from_rgb(255, 210, 85),
        "CH" => Color32::from_rgb(255, 125, 125),
        "RU" => Color32::from_rgb(120, 190, 255),
        "EU" => Color32::from_rgb(105, 160, 255),
        "CA" => Color32::from_rgb(255, 130, 110),
        "SE" => Color32::from_rgb(255, 220, 90),
        "CY" => Color32::from_rgb(250, 180, 95),
        "CN" => Color32::from_rgb(255, 120, 100),
        "KZ" | "UA" | "BY" => Color32::from_rgb(115, 205, 255),
        "GB" | "FR" | "PL" => Color32::from_rgb(160, 195, 255),
        _ => Color32::from_rgb(185, 195, 210),
    }
}

fn copy_row(ui: &mut egui::Ui, label: &str, value: &str, log: &mut Vec<String>) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).color(Color32::from_rgb(175, 188, 208)));
        ui.monospace(RichText::new(value).color(Color32::from_rgb(235, 242, 252)));
        if ui.small_button("копир.").on_hover_text("Скопировать в буфер обмена").clicked() {
            ui.ctx().copy_text(value.to_string());
            log.push(format!("Скопировано: {value}"));
        }
    });
}

fn copy_all_text(s: &ServerInfo) -> String {
    let mut t = format!("{} [{}]\n", s.name, s.country);
    if !s.v4.is_empty() { t += &format!("IPv4: {}\n", s.v4.join(", ")); }
    if !s.v6.is_empty() { t += &format!("IPv6: {}\n", s.v6.join(", ")); }
    if let Some(h) = &s.dot { t += &format!("DoT: tls://{h}:853\n"); }
    if let Some(u) = &s.doh { t += &format!("DoH: {u}\n"); }
    if let Some(q) = &s.doq { t += &format!("DoQ: {q}\n"); }
    if s.doh3 { t += "DoH3 (HTTP/3 QUIC): поддерживается\n"; }
    if s.odoh { t += "ODoH (RFC 9230): поддерживается\n"; }
    t
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let ctx = &ctx;
        self.poll();
        if self.autostart {
            self.autostart = false;
            self.start(ctx);
        }
        let mut copied: Vec<String> = Vec::new();

        // ───── верхняя панель ─────
        egui::Panel::top("top").show(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.heading(RichText::new("DNS Pilot").color(Color32::from_rgb(100, 185, 255)));
                ui.separator();
                if self.running {
                    if ui.button(RichText::new("Остановить").strong().color(Color32::from_rgb(250, 125, 115))).on_hover_text("Прервать текущий тест").clicked() {
                        self.cancel.store(true, Ordering::Relaxed);
                    }
                } else if ui.button(RichText::new("Начать тест").strong().color(Color32::from_rgb(100, 235, 145)))
                    .on_hover_text("Тестирует все выбранные протоколы (UDP, DoT, DoH) и считает ping, скорость резолва и холодный запрос")
                    .clicked()
                {
                    self.start(ctx);
                }
                ui.separator();
                ui.add_enabled_ui(!self.running, |ui| {
                    ui.checkbox(&mut self.use_v4, "IPv4").on_hover_text("Проверять IPv4-адреса серверов");
                    ui.checkbox(&mut self.use_v6, "IPv6").on_hover_text("Проверять IPv6-адреса (если провайдер поддерживает IPv6)");
                    ui.separator();
                    ui.checkbox(&mut self.use_udp, "UDP").on_hover_text("Обычный DNS (порт 53). Минимальный пинг, но провайдер видит запросы.");
                    ui.checkbox(&mut self.use_dot, "DoT").on_hover_text("DNS-over-TLS (порт 853). Шифрует DNS через TLS.");
                    ui.checkbox(&mut self.use_doh, "DoH").on_hover_text("DNS-over-HTTPS (порт 443). Нативно работает в Windows 11 и браузерах.");
                    ui.separator();
                    ui.label("Доменов:").on_hover_text("Сколько доменов тестировать на каждый сервер");
                    ui.add(egui::Slider::new(&mut self.domain_count, 3..=DOMAINS.len())).on_hover_text("Больше доменов — точнее результат");
                });
                ui.separator();
                ui.label(RichText::new(format!("Регион: [{}]", self.user_country)).color(Color32::from_rgb(255, 195, 95)).strong())
                    .on_hover_text("Автоопределение региона Windows. Местные DNS этой страны включены в тест.");
                ui.separator();
                ui.label(RichText::new("IPv4").color(Color32::from_rgb(95, 225, 130)).strong())
                    .on_hover_text("IPv4 работает");
                match self.v6_ok {
                    Some(true) => {
                        ui.label(RichText::new("IPv6: OK").color(Color32::from_rgb(95, 225, 130)).strong())
                            .on_hover_text("IPv6 работает у вашего провайдера");
                    }
                    Some(false) => {
                        ui.label(RichText::new("IPv6: НЕТ").color(Color32::from_rgb(250, 95, 95)).strong())
                            .on_hover_text("IPv6 у вашего провайдера не работает — IPv6-проверки пропущены");
                    }
                    None => {
                        ui.label(RichText::new("IPv6: ?").color(Color32::from_rgb(165, 175, 190)))
                            .on_hover_text("Запустите тест, чтобы проверить доступность IPv6");
                    }
                }
            });

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.tab, ActiveTab::Bench, "Тест DNS")
                    .on_hover_text("Сводная таблица: одна строка на сервер с отдельными колонками для каждого протокола");
                ui.selectable_value(&mut self.tab, ActiveTab::Win10NoDoh, "Windows 10 / Без DoH")
                    .on_hover_text("Как включить DoH/DoT/DoQ на Windows 10 или если роутер от провайдера заблокирован");
                ui.selectable_value(&mut self.tab, ActiveTab::ProtocolsAndRouter, "Протоколы и роутер")
                    .on_hover_text("Объяснение UDP, DoT, DoH, DoH3, DoQ, ODoH простыми словами");
                ui.selectable_value(&mut self.tab, ActiveTab::AiHelper, "ИИ-помощник")
                    .on_hover_text("Подключение своего API-ключа или локальной Ollama для разбора результатов и поиска новых DNS");
                ui.separator();
                if ui.add_enabled(!self.sys_busy, egui::Button::new("Утечка DNS"))
                    .on_hover_text("Проверяет, есть ли утечка DNS к провайдеру, через чей резолвер реально уходят запросы и включена ли защита SMHNR")
                    .clicked()
                {
                    self.say(true, "Проверяю утечку DNS…");
                    self.run_sys_popup(ctx, "Проверка утечки DNS", sys::check_dns_leak);
                }
                if ui.add_enabled(!self.sys_busy, egui::Button::new("DNSSEC / ECH"))
                    .on_hover_text("Проверяет через выбранный DoH-сервер: проверяются ли цифровые подписи DNSSEC и отдаёт ли он реальный ECH-ключ для скрытия имени сайта (SNI)")
                    .clicked()
                {
                    let srv_label = self.selected_server().map(|s| s.name.clone()).unwrap_or_else(|| "Cloudflare".into());
                    let url = self.selected_server().and_then(|s| s.doh.clone())
                        .unwrap_or_else(|| "https://cloudflare-dns.com/dns-query".into());
                    self.say(true, format!("Проверяю DNSSEC/ECH через {srv_label}…"));
                    self.run_sys_popup(ctx, "Проверка DNSSEC и ECH", move || {
                        let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
                        let res = rt.block_on(dns::check_dnssec_and_ech(&url))?;
                        let verdict = if res.contains("DNSSEC (AD): ДА") && res.contains("ECH-ключ: ДА") {
                            "ВЕРДИКТ: ОТЛИЧНО — подписи DNSSEC проверяются, ECH поддерживается."
                        } else if res.contains("DNSSEC (AD): ДА") {
                            "ВЕРДИКТ: ХОРОШО — подписи DNSSEC проверяются (защита от подмены DNS есть). Ключ ECH в этом ответе не пришёл."
                        } else {
                            "ВЕРДИКТ: СЛАБО — флаг DNSSEC (AD) не подтверждён."
                        };
                        Ok(format!(
                            "{verdict}

Сервер: {srv_label}
DoH: {url}
{}",
                            res.replace(" | ", "
")
                        ))
                    });
                }
            });

            if self.running {
                let total = self.targets.len().max(1);
                ui.add(egui::ProgressBar::new(self.done as f32 / total as f32).text(format!("{} / {}", self.done, total)));
            }
            ui.collapsing("Добавить свой DNS-сервер", |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label("IP:");
                    ui.add(egui::TextEdit::singleline(&mut self.custom_ip).desired_width(150.0));
                    ui.label("DoT-хост:");
                    ui.add(egui::TextEdit::singleline(&mut self.custom_dot).desired_width(170.0));
                    ui.label("DoH-URL:");
                    ui.add(egui::TextEdit::singleline(&mut self.custom_doh).desired_width(250.0));
                    if ui.button("Добавить").on_hover_text("Добавить сервер в список и протестировать").clicked() {
                        self.add_custom();
                    }
                });
            });
            ui.add_space(4.0);
        });

        // ───── нижняя строка статуса ─────
        egui::Panel::bottom("status").show(ui, |ui| {
            ui.add_space(3.0);
            if let Some((ok, text)) = self.log.last() {
                let c = if *ok { Color32::from_rgb(130, 225, 150) } else { Color32::from_rgb(250, 125, 115) };
                ui.label(RichText::new(text).color(c));
            }

            ui.add_space(3.0);
        });

        // ───── правая панель: детали, применение, твики ─────
        egui::Panel::right("side").min_size(370.0).default_size(395.0).show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.add_space(6.0);
                ui.heading("Выбранный сервер");
                let sel = self.selected_server().cloned();
                match &sel {
                    None => {
                        ui.label(RichText::new("Нажмите на строку в таблице (после теста лучший выбирается сам).").color(Color32::from_rgb(170, 180, 195)));
                    }
                    Some(s) => {
                        ui.label(RichText::new(format!("[{}] {}", s.country, s.name)).strong().size(16.0).color(country_color(&s.country)));
                        ui.label(RichText::new(&s.note).color(Color32::from_rgb(180, 190, 205)));
                        ui.add_space(4.0);
                        for (i, a) in s.v4.iter().enumerate() {
                            copy_row(ui, if i == 0 { "IPv4 осн." } else { "IPv4 зап." }, a, &mut copied);
                        }
                        for (i, a) in s.v6.iter().enumerate() {
                            copy_row(ui, if i == 0 { "IPv6 осн." } else { "IPv6 зап." }, a, &mut copied);
                        }
                        if let Some(h) = &s.dot { copy_row(ui, "DoT (853)", h, &mut copied); }
                        if let Some(u) = &s.doh { copy_row(ui, "DoH (443)", u, &mut copied); }
                        if let Some(q) = &s.doq { copy_row(ui, "DoQ (QUIC)", q, &mut copied); }
                        if s.doh3 || s.odoh {
                            ui.label(RichText::new(format!("Доп. протоколы: {}", s.modern_protos())).color(Color32::from_rgb(115, 205, 255)));
                        }
                        if ui.button("Скопировать всё одним блоком").on_hover_text("Копирует все IP, DoT, DoH и DoQ адреса выбранного сервера").clicked() {
                            ui.ctx().copy_text(copy_all_text(s));
                            copied.push(format!("Скопированы данные: {}", s.name));
                        }
                    }
                }

                ui.add_space(10.0);
                ui.separator();
                ui.heading("Применить DNS");
                match self.is_admin {
                    Some(false) => {
                        ui.colored_label(Color32::from_rgb(250, 205, 85), "Нужны права администратора, чтобы менять DNS и карту.");
                        if ui.button("Перезапустить от имени администратора").clicked() {
                            match sys::relaunch_as_admin() {
                                Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                                Err(e) => self.say(false, e),
                            }
                        }
                    }
                    Some(true) => {
                        ui.label(RichText::new("Права администратора: OK").color(Color32::from_rgb(100, 225, 140)));
                    }
                    None => {}
                }
                if !self.adapters.is_empty() {
                    egui::ComboBox::from_label("Адаптер")
                        .selected_text(self.adapters[self.adapter_sel.min(self.adapters.len() - 1)].name.clone())
                        .show_ui(ui, |ui| {
                            for (i, a) in self.adapters.iter().enumerate() {
                                ui.selectable_value(&mut self.adapter_sel, i, format!("{} — {}", a.name, a.desc));
                            }
                        });
                }
                ui.checkbox(&mut self.ap_v4, "Прописать IPv4-адреса").on_hover_text("Задать IPv4 DNS на выбранном адаптере");
                ui.checkbox(&mut self.ap_v6, "Прописать IPv6-адреса").on_hover_text("Задать IPv6 DNS (если провайдер поддерживает IPv6)");
                ui.checkbox(&mut self.ap_doh, "Включить шифрование DoH (Win 11)").on_hover_text("Работает даже если роутер от провайдера заблокирован");
                ui.add_enabled(self.ap_doh, egui::Checkbox::new(&mut self.ap_strict, "Строго: без возврата на обычный DNS"))
                    .on_hover_text("Запрещает откат на открытый UDP, если DoH временно недоступен");

                let can = !self.sys_busy && !self.adapters.is_empty() && sel.is_some();
                let can_adp = !self.sys_busy && !self.adapters.is_empty();
                ui.horizontal_wrapped(|ui| {
                    if ui.add_enabled(can, egui::Button::new(RichText::new("Применить DNS").strong().color(Color32::from_rgb(100, 235, 145))))
                        .on_hover_text("Сохраняет бэкап текущих DNS и применяет выбранный сервер")
                        .clicked()
                    {
                        if let (Some(s), Some(a)) = (&sel, self.adapters.get(self.adapter_sel)) {
                            let req = sys::ApplyReq {
                                if_index: a.index,
                                v4: if self.ap_v4 { s.v4.clone() } else { vec![] },
                                v6: if self.ap_v6 { s.v6.clone() } else { vec![] },
                                doh: if self.ap_doh { s.doh.clone() } else { None },
                                strict: self.ap_strict,
                            };
                            self.say(true, format!("Применяю {}…", s.name));
                            self.run_sys(ctx, move || sys::apply_dns(&req));
                        }
                    }
                    if ui.add_enabled(can_adp, egui::Button::new("Вернуть прежние")).on_hover_text("Возвращает DNS до изменения").clicked() {
                        let idx = self.adapters[self.adapter_sel.min(self.adapters.len() - 1)].index;
                        self.run_sys(ctx, move || sys::restore_dns(idx));
                    }
                    if ui.add_enabled(can_adp, egui::Button::new("Сбросить (DHCP)")).on_hover_text("Автоматические DNS от роутера").clicked() {
                        let idx = self.adapters[self.adapter_sel.min(self.adapters.len() - 1)].index;
                        self.run_sys(ctx, move || sys::reset_dns(idx));
                    }
                });

                ui.add_space(10.0);
                ui.separator();
                ui.heading("Безопасный твик ПК");
                ui.label(RichText::new("Отключает фоновый захват Game DVR, P2P-раздачу обновлений Windows и чистит кэш DNS.").color(Color32::from_rgb(180, 190, 205)));
                ui.horizontal_wrapped(|ui| {
                    if ui.add_enabled(!self.sys_busy, egui::Button::new(RichText::new("Применить твик ПК").strong()))
                        .on_hover_text("Обратимые настройки реестра Windows (старые значения сохраняются в tweaks_backup.json)")
                        .clicked()
                    {
                        self.run_sys(ctx, sys::apply_tweaks);
                    }
                    if ui.add_enabled(!self.sys_busy, egui::Button::new("Откатить твик")).on_hover_text("Вернуть прежние значения реестра").clicked() {
                        self.run_sys(ctx, sys::rollback_tweaks);
                    }
                });

                ui.add_space(10.0);
                ui.separator();
                ui.heading("Сетевой твик Windows (интернет / DNS)");
                ui.label(RichText::new("Безопасные обратимые настройки Windows для стабильного интернета и защиты от утечки DNS (есть откат).").color(Color32::from_rgb(180, 190, 205)));
                egui::CollapsingHeader::new("Что именно меняется в Windows").show(ui, |ui| {
                    ui.label("• DisableSmartNameResolution = 1 (защита от утечки DNS через SMHNR)");
                    ui.label("• NetworkThrottlingIndex = 0xFFFFFFFF (без троттлинга сети в играх)");
                    ui.label("• SystemResponsiveness = 10 (меньше пауз при обработке пакетов)");
                    ui.label("• Очистка кэша DNS (ipconfig /flushdns)");
                });
                let can_net = !self.sys_busy && self.is_admin == Some(true);
                ui.horizontal_wrapped(|ui| {
                    if ui.add_enabled(can_net, egui::Button::new(RichText::new("Применить сетевой твик").strong().color(Color32::from_rgb(115, 210, 255))))
                        .on_hover_text("Применяет безопасные настройки интернета и DNS в реестре Windows (бэкап в net_tweaks_backup.json)")
                        .clicked()
                    {
                        self.run_sys(ctx, sys::apply_net_tweaks);
                    }
                    if ui.add_enabled(can_net, egui::Button::new("Откатить сетевой")).on_hover_text("Вернуть прежние настройки интернета и DNS Windows").clicked() {
                        self.run_sys(ctx, sys::rollback_net_tweaks);
                    }
                });

                ui.add_space(10.0);
                ui.separator();
                ui.heading("Твик сетевой карты (игры / пинг)");
                ui.label(RichText::new("Безопасные обратимые настройки Windows 10/11 и адаптера (есть откат).").color(Color32::from_rgb(180, 190, 205)));
                egui::CollapsingHeader::new("Что именно меняется").show(ui, |ui| {
                    ui.label("• Автоопределение типа карты: Wi-Fi или LAN (Ethernet)");
                    ui.label("• Для Wi-Fi: PowerSave/PacketCoalescing/Wi-Fi Offload → выкл, роуминг → мин");
                    ui.label("• Для LAN: EEE, Interrupt Moderation, Power Saving, Flow Control → выкл");
                    ui.label("• TCP: Auto-Tuning → normal, RSS → enabled, ECN → disabled, Timestamps → enabled");
                });
                if self.is_admin != Some(true) {
                    ui.colored_label(Color32::from_rgb(250, 195, 85), "Кнопки ниже неактивны: запустите от имени администратора (кнопка выше).");
                }
                let can_nic = can_adp && self.is_admin == Some(true);
                ui.horizontal_wrapped(|ui| {
                    if ui.add_enabled(can_nic, egui::Button::new(RichText::new("Применить твик карты").strong().color(Color32::from_rgb(255, 205, 95))))
                        .on_hover_text("Убирает микролаги и экономию энергии на сетевой карте (нужны права администратора, есть полный откат)")
                        .clicked()
                    {
                        let name = self.adapters[self.adapter_sel.min(self.adapters.len() - 1)].name.clone();
                        self.run_sys(ctx, move || sys::apply_nic_tweaks(&name));
                    }
                    if ui.add_enabled(can_nic, egui::Button::new("Откатить карту")).on_hover_text("Вернуть прежние настройки адаптера из nic_backup.json").clicked() {
                        self.run_sys(ctx, sys::rollback_nic_tweaks);
                    }
                });
                ui.add_space(8.0);
            });
        });

        // ───── центральная панель ─────
        egui::CentralPanel::default().show(ui, |ui| {
            match self.tab {
                ActiveTab::Win10NoDoh => {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        ui.heading("Windows 10 / если не работает DoH в Windows 11");
                        ui.add_space(6.0);
                        ui.label("В Windows 10 нет системного DoH, но шифрованный DNS отлично работает поверх любого заблокированного роутера провайдера:");
                        ui.add_space(8.0);
                        ui.group(|ui| {
                            ui.label(RichText::new("1. Только браузер (самый простой способ)").strong());
                            ui.label("• Chrome / Edge / Brave: Настройки → Безопасность → Использовать безопасный DNS → Свой URL.");
                            ui.label("• Firefox: Настройки → Приватность и защита → DNS через HTTPS → Максимальная защита (без отката).");
                            if let Some(s) = self.selected_server().cloned() {
                                if let Some(u) = &s.doh { copy_row(ui, "DoH URL", u, &mut copied); }
                            }
                        });
                        ui.add_space(8.0);
                        ui.group(|ui| {
                            ui.label(RichText::new("2. Весь ПК — dnscrypt-proxy (служба Windows)").strong());
                            ui.label(r"Распакуй dnscrypt-proxy-win64 в C:\dnscrypt-proxy, поставь службу и укажи IPv4 DNS 127.0.0.1.");
                            let srv_name = self.selected_server().map(|s| s.name.clone()).unwrap_or_else(|| "Cloudflare".into());
                            let snippet = format!("listen_addresses = ['127.0.0.1:53']\nignore_system_dns = true\n# Сервер: {srv_name}\ndoh_servers = true\ndoq_servers = true\n");
                            ui.monospace(&snippet);
                            ui.horizontal(|ui| {
                                if ui.button("Скопировать заготовку toml").clicked() {
                                    ui.ctx().copy_text(snippet);
                                    copied.push("Скопирован dnscrypt-proxy.toml".into());
                                }
                                if ui.button("Сохранить в C:\\dnscrypt-proxy").on_hover_text(r"Создаёт C:\dnscrypt-proxy\dnscrypt-proxy.toml с поддержкой DoH/DoQ/ODoH").clicked() {
                                    let name = srv_name.clone();
                                    self.run_sys(ctx, move || sys::write_dnscrypt_config(&name));
                                }
                            });
                        });
                    });
                }
                ActiveTab::ProtocolsAndRouter => {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        ui.heading("Протоколы DNS и заблокированный роутер провайдера");
                        ui.add_space(6.0);
                        ui.label(RichText::new("Роутер от провайдера трогать НЕ нужно — настройки Windows, браузера и прокси имеют приоритет.").color(Color32::from_rgb(100, 230, 145)).strong());
                        ui.add_space(8.0);
                        ui.label("• UDP (53) — самый быстрый отклик, но без шифрования (провайдер видит домены).");
                        ui.label("• DoT (853) — шифрование через TLS (для роутеров, Android и прокси).");
                        ui.label("• DoH (443) — маскируется под HTTPS (нативно в Windows 11 и браузерах).");
                        ui.label("• DoH3 (HTTP/3 QUIC) — быстрее при потере пакетов (подхватывается браузерами автоматически).");
                        ui.label("• DoQ (UDP:853 QUIC) — 0-RTT переподключение (через dnscrypt-proxy / YogaDNS).");
                        ui.label("• ODoH (RFC 9230) — разделяет IP и запрос через прокси (максимальная приватность).");
                        ui.label("• Холодный запрос — ответ на новый домен, которого ещё нет в кэше сервера.");
                        ui.add_space(6.0);
                        ui.label(RichText::new("Важно про DoH на роутере: если на роутере, в VPN или Tailscale включён перехват DNS / DoH, запросы на порт 53 перенаправляются локально (0–2 мс), а DoT (853) может давать ERR. Для честных замеров временно отключите перехват/VPN.").color(Color32::from_rgb(255, 200, 95)));
                    });
                }
                ActiveTab::AiHelper => {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        ui.heading("ИИ-помощник (свой API-ключ или локальная Ollama)");
                        ui.add_space(6.0);
                        ui.label("Можно подключить локальную Ollama (бесплатно, без ключа) или любой OpenAI-совместимый API (OpenRouter, Groq, OpenAI, Gemini OpenAI endpoint).");
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            ui.label("Endpoint URL:");
                            ui.add(egui::TextEdit::singleline(&mut self.ai_endpoint).desired_width(420.0));
                        });
                        ui.horizontal(|ui| {
                            ui.label("Модель:");
                            ui.add(egui::TextEdit::singleline(&mut self.ai_model).desired_width(220.0));
                            ui.label("API-ключ (пусто для Ollama):");
                            ui.add(egui::TextEdit::singleline(&mut self.ai_key).password(true).desired_width(260.0));
                        });
                        ui.add_space(6.0);
                        ui.label("Вопрос (результаты теста прикрепятся автоматически):");
                        ui.add(egui::TextEdit::multiline(&mut self.ai_prompt).desired_rows(3).desired_width(680.0));
                        ui.add_space(6.0);
                        if ui.add_enabled(!self.ai_busy, egui::Button::new(RichText::new("Спросить ИИ по тесту").strong()))
                            .on_hover_text("Отправляет топ-8 результатов теста в указанную модель")
                            .clicked()
                        {
                            self.ask_ai(ctx);
                        }
                        ui.add_space(8.0);
                        if !self.ai_reply.is_empty() {
                            ui.group(|ui| {
                                ui.label(RichText::new("Ответ ИИ:").strong());
                                ui.label(&self.ai_reply);
                            });
                        }
                    });
                }
                ActiveTab::Bench => {
                    if self.results.is_empty() {
                        ui.vertical_centered(|ui| {
                            ui.add_space(80.0);
                            ui.heading("Найдём лучший DNS именно у вас");
                            ui.label("Одна строка на сервер — сразу видно UDP, DoT, DoH, поддержку DoQ / DoH3 / ODoH, Ping и Холодный запрос.");
                            ui.add_space(8.0);
                            ui.label(RichText::new(format!("Серверов в списке: {} · Регион: [{}]", self.servers.len(), self.user_country)).color(Color32::from_rgb(155, 195, 240)));
                        });
                    } else {
                        let rows = self.grouped_rows();
                        let mut clicked_srv: Option<usize> = None;
                        let sel_srv = self.selected_server_idx;
                        let blocked_set: BTreeSet<String> = self.isp_blocked_udp.iter().cloned().collect();

                        if self.dns_intercepted {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(
                                        "Обнаружен перехват DNS (0–2 мс по UDP на зарубежных серверах): на роутере, в VPN или Tailscale включён DoH/прокси. Замеры скорости и DoT/DoH могут быть искажены."
                                    )
                                    .color(Color32::from_rgb(255, 130, 120))
                                    .strong(),
                                );
                            });
                            ui.add_space(4.0);
                        }
                        if !self.isp_blocked_udp.is_empty() {
                            let list = self.isp_blocked_udp.join(", ");
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "Фильтр провайдера на UDP:53 — домен(ы): {list}. Это не потеря пакетов: по DoT/DoH они работают нормально."
                                    ))
                                    .color(Color32::from_rgb(255, 200, 95))
                                    .strong(),
                                );
                            });
                            ui.add_space(4.0);
                        }

                        TableBuilder::new(ui)
                            .striped(true)
                            .resizable(true)
                            .sense(egui::Sense::click())
                            .column(Column::exact(30.0))
                            .column(Column::exact(48.0))
                            .column(Column::initial(175.0).at_least(110.0).clip(true))
                            .column(Column::exact(64.0))
                            .column(Column::exact(64.0))
                            .column(Column::exact(64.0))
                            .column(Column::exact(48.0))
                            .column(Column::exact(48.0))
                            .column(Column::exact(60.0))
                            .column(Column::exact(72.0))
                            .column(Column::exact(54.0))
                            .column(Column::exact(62.0))
                            .column(Column::remainder().at_least(80.0).clip(true))
                            .header(26.0, |mut h| {
                                let headers = [
                                    ("#", "Место в рейтинге (лучшие сверху)"),
                                    ("Страна", "Код страны оператора/сервера"),
                                    ("Сервер", "Название DNS-провайдера"),
                                    ("UDP", "Время ответа по обычному UDP (порт 53). Самый низкий пинг, но без шифрования."),
                                    ("DoT", "Время ответа по DNS-over-TLS (порт 853). Шифрование через TLS."),
                                    ("DoH", "Время ответа по DNS-over-HTTPS (порт 443). Работает нативно в Windows 11 и браузерах."),
                                    ("DoQ", "Поддержка DNS-over-QUIC (UDP:853). Работает через dnscrypt-proxy / YogaDNS."),
                                    ("DoH3", "Поддержка HTTP/3 поверх QUIC. Браузеры включают автоматически."),
                                    ("Ping", "Лучший TCP-пинг до сервера"),
                                    ("Холодный", "Ответ на новый некэшированный домен (показывает реальную скорость без кэша)"),
                                    ("Ответы", "Сколько тестовых запросов прошло успешно"),
                                    ("Потери", "Процент потерянных или неотвеченных DNS-запросов по всем проверенным протоколам (ниже — стабильнее)"),
                                    ("Заметки", "Ошибки или предупреждения (например, подмена NXDOMAIN)"),
                                ];
                                for (title, tip) in headers {
                                    h.col(|ui| { ui.strong(title).on_hover_text(tip); });
                                }
                            })
                            .body(|body| {
                                body.rows(26.0, rows.len(), |mut row| {
                                    let r = &rows[row.index()];
                                    let sinfo = self.run_servers.get(r.server_idx);
                                    row.set_selected(sel_srv == Some(r.server_idx));

                                    let rank = row.index() + 1;
                                    row.col(|ui| {
                                        if rank == 1 && r.best_score.is_some() {
                                            ui.label(RichText::new("1").color(Color32::from_rgb(255, 210, 70)).strong());
                                        } else {
                                            ui.label(rank.to_string());
                                        }
                                    });
                                    row.col(|ui| {
                                        ui.label(RichText::new(format!("[{}]", r.country)).color(country_color(&r.country)).strong());
                                    });
                                    row.col(|ui| {
                                        ui.add(egui::Label::new(RichText::new(&r.name).strong()).truncate())
                                            .on_hover_text(sinfo.map(|s| s.note.as_str()).unwrap_or(""));
                                    });
                                    row.col(|ui| { ui.label(proto_cell_text(r.udp_idx.and_then(|i| self.results.get(i)))); });
                                    row.col(|ui| { ui.label(proto_cell_text(r.dot_idx.and_then(|i| self.results.get(i)))); });
                                    row.col(|ui| { ui.label(proto_cell_text(r.doh_idx.and_then(|i| self.results.get(i)))); });
                                    row.col(|ui| {
                                        let has = sinfo.map(|s| s.doq.is_some()).unwrap_or(false);
                                        ui.label(if has { RichText::new("OK").color(Color32::from_rgb(100, 225, 145)).strong() } else { RichText::new("—").weak() });
                                    });
                                    row.col(|ui| {
                                        let has = sinfo.map(|s| s.doh3).unwrap_or(false);
                                        ui.label(if has { RichText::new("OK").color(Color32::from_rgb(110, 200, 255)).strong() } else { RichText::new("—").weak() });
                                    });
                                    row.col(|ui| {
                                        match r.best_ping {
                                            Some(ms) => { ui.label(RichText::new(format!("{ms:.0} мс")).color(ms_color(ms))); }
                                            None => { ui.label(RichText::new("—").weak()); }
                                        }
                                    });
                                    row.col(|ui| {
                                        match r.best_cold {
                                            Some(ms) => { ui.label(RichText::new(format!("{ms:.0} мс")).color(ms_color(ms))); }
                                            None => { ui.label(RichText::new("—").weak()); }
                                        }
                                    });
                                    row.col(|ui| {
                                        if r.best_total > 0 {
                                            let c = if r.best_ok == r.best_total { Color32::from_rgb(95, 225, 130) } else { Color32::from_rgb(245, 115, 105) };
                                            ui.label(RichText::new(format!("{}/{}", r.best_ok, r.best_total)).color(c));
                                        } else {
                                            ui.label(RichText::new("—").weak());
                                        }
                                    });
                                    row.col(|ui| {
                                        let mut ok_sum = 0u32;
                                        let mut tot_sum = 0u32;
                                        let mut filtered_hits = 0u32;
                                        let mut tip_lines: Vec<String> = Vec::new();
                                        for (label, idx_opt) in [("UDP", r.udp_idx), ("DoT", r.dot_idx), ("DoH", r.doh_idx)] {
                                            let Some(res) = idx_opt.and_then(|i| self.results.get(i)) else { continue; };
                                            ok_sum += res.ok;
                                            tot_sum += res.total;
                                            if !res.failed_domains.is_empty() {
                                                let mut real_doms = Vec::new();
                                                let mut filt_doms = Vec::new();
                                                for d in &res.failed_domains {
                                                    if label == "UDP" && blocked_set.contains(d) {
                                                        filtered_hits += 1;
                                                        filt_doms.push(d.as_str());
                                                    } else {
                                                        real_doms.push(d.as_str());
                                                    }
                                                }
                                                if !filt_doms.is_empty() {
                                                    tip_lines.push(format!("{label} (фильтр провайдера): {}", filt_doms.join(", ")));
                                                }
                                                if !real_doms.is_empty() {
                                                    tip_lines.push(format!("{label} (не ответили): {}", real_doms.join(", ")));
                                                }
                                            }
                                        }
                                        if tot_sum > 0 {
                                            let total_miss = tot_sum.saturating_sub(ok_sum);
                                            let real_miss = total_miss.saturating_sub(filtered_hits);
                                            let base_tip = if tip_lines.is_empty() {
                                                format!("Ответов: {ok_sum}/{tot_sum} (потерь нет)")
                                            } else {
                                                format!("Ответов: {ok_sum}/{tot_sum}
{}", tip_lines.join("
"))
                                            };
                                            if real_miss == 0 && filtered_hits > 0 {
                                                ui.label(RichText::new("фильтр").color(Color32::from_rgb(135, 195, 250)).strong())
                                                    .on_hover_text(format!("{base_tip}
Это не потеря пакетов, а блокировка провайдером на порту 53."));
                                            } else {
                                                let loss_pct = (real_miss as f64 / tot_sum as f64) * 100.0;
                                                let c = if real_miss == 0 {
                                                    Color32::from_rgb(95, 225, 130)
                                                } else if loss_pct < 15.0 {
                                                    Color32::from_rgb(250, 210, 90)
                                                } else {
                                                    Color32::from_rgb(245, 115, 105)
                                                };
                                                ui.label(RichText::new(format!("{loss_pct:.0}%")).color(c).strong())
                                                    .on_hover_text(base_tip);
                                            }
                                        } else {
                                            ui.label(RichText::new("—").weak());
                                        }
                                    });
                                    row.col(|ui| {
                                        let (vtext, vcolor) = row_verdict(r, sinfo, &self.results, &blocked_set);
                                        ui.add(egui::Label::new(RichText::new(&vtext).color(vcolor)).truncate())
                                            .on_hover_text(format!("{vtext}\n{}", sinfo.map(|s| s.note.as_str()).unwrap_or("")));
                                    });
                                    if row.response().clicked() {
                                        clicked_srv = Some(r.server_idx);
                                    }
                                });
                            });

                        if clicked_srv.is_some() {
                            self.selected_server_idx = clicked_srv;
                        }
                    }
                }
            }
        });

        if self.popup_open {
            let mut open = self.popup_open;
            let mut close_now = false;
            let title_color = if self.popup_ok { Color32::from_rgb(100, 230, 145) } else { Color32::from_rgb(250, 125, 115) };
            let title = self.popup_title.clone();
            let body = self.popup_text.clone();
            egui::Window::new(title)
                .open(&mut open)
                .collapsible(false)
                .resizable(true)
                .default_width(540.0)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.add(egui::Label::new(RichText::new(&body).color(title_color)).selectable(true));
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.button("Скопировать результат").clicked() {
                            ui.ctx().copy_text(body.clone());
                            copied.push("Результат диагностики скопирован".into());
                        }
                        if ui.button("Закрыть").clicked() {
                            close_now = true;
                        }
                    });
                });
            if !open || close_now {
                self.popup_open = false;
            }
        }

        for c in copied {
            self.say(true, c);
        }
        if self.running {
            ctx.request_repaint_after(std::time::Duration::from_millis(250));
        }
    }
}
