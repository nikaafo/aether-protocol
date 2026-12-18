//! Multi-path egress: путь, который реально управляет отправкой.
//!
//! До этого модуля `PathManager` и `optimal_transport` жили только в тестах:
//! `Connection` отправлял всё на один `peer_addr`, а посчитанная «аллокация»
//! ни на что не влияла. Здесь она влияет:
//!
//! ```text
//! PathEgress::pick(len)  ──►  (PathId, сокет, режим, адрес)
//!         ▲                            │
//!         │                            ▼
//! OptimalTransportSolver        Connection::send_frame
//! (RTT / потери / цена пути)    (+ ExtType::PathId в кадре)
//! ```
//!
//! # Окна, а не один кадр
//!
//! Бюджет распределяется **окнами** (`window_bytes`): план считается один раз
//! на окно, каждый отправленный кадр вычитается из бюджета своего пути, окно
//! закрывается — план пересчитывается по свежей телеметрии. Считать OT на
//! каждый кадр бессмысленно: обратная связь (RTT/потери) приходит на порядки
//! реже, чем уходят кадры.
//!
//! # Что считается своим путём
//!
//! Планируются только пути, у которых есть **egress-сокет** (созданные через
//! [`PathEgress::open_path`]). Путь, принятый от пира через `PathChallenge`,
//! регистрируется ради приёма и атрибуции, но трафик по нему не отправляется:
//! своего адреса на нём у нас нет.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::error::{Error, Result};
use crate::framing::{ExtType, Extension, Frame};
use crate::multipath::{PathId, PathManager};
use crate::optimal_transport::{
    OptimalTransportConfig, OptimalTransportSolver, PathCharacteristics,
};

/// Как отправлять датаграмму по пути.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressMode {
    /// Сокет `connect()`-нут к пиру: `UdpSocket::send`.
    Connected,
    /// Сокет не подключён: `UdpSocket::send_to` с адресом пира.
    Addressed,
}

/// Настройки мультипути.
#[derive(Debug, Clone)]
pub struct PathEgressConfig {
    /// Размер окна: сколько байт отправляем по одному плану.
    pub window_bytes: u64,
    /// Максимум путей, включая основной (совпадает с `PathManager`).
    pub max_paths: usize,
    /// Веса, лимиты и `min_paths_for_ot` из optimal transport.
    pub ot: OptimalTransportConfig,
}

impl Default for PathEgressConfig {
    fn default() -> Self {
        Self {
            window_bytes: 256 * 1024,
            max_paths: 4,
            ot: OptimalTransportConfig::default(),
        }
    }
}

/// Куда отправить конкретную датаграмму.
#[derive(Debug, Clone)]
pub struct Route {
    pub path_id: PathId,
    pub socket: Arc<UdpSocket>,
    pub mode: EgressMode,
    pub remote: SocketAddr,
}

/// Мультипутный egress одного соединения.
pub struct PathEgress {
    manager: PathManager,
    primary_id: PathId,
    primary_remote: SocketAddr,
    /// Свой сокет для каждого пути, по которому мы вправе отправлять.
    sockets: HashMap<PathId, Arc<UdpSocket>>,
    modes: HashMap<PathId, EgressMode>,
    /// Накопленный дефицит обслуживания по путям (DRR).
    ///
    /// План добавляет каждому пути его долю байт; отправка вычитает размер
    /// кадра. Доли, меньшие одного кадра, не теряются между окнами — иначе путь
    /// с 20% бюджета не получил бы ни одного кадра.
    deficit: HashMap<PathId, f64>,
    /// Последний план (для тестов и наблюдаемости).
    last_plan: Vec<(PathId, u64)>,
    /// Момент отправки PathChallenge по пути (`None` — не наш путь).
    pending: HashMap<PathId, Instant>,
    /// Сокеты, с которых уже читает форвардер.
    forwarded: HashSet<PathId>,
    tx: mpsc::Sender<(PathId, Vec<u8>)>,
    rx: mpsc::Receiver<(PathId, Vec<u8>)>,
    config: PathEgressConfig,
}

impl PathEgress {
    /// Взять существующий сокет соединения как основной путь.
    pub fn new(
        connection_id: u64,
        primary: Arc<UdpSocket>,
        mode: EgressMode,
        remote: SocketAddr,
        config: PathEgressConfig,
    ) -> Result<Self> {
        let local = primary.local_addr().map_err(Error::Io)?;
        let mut manager = PathManager::new(connection_id, config.max_paths.max(2));
        let primary_id = manager.register_primary(local, remote);

        let mut sockets = HashMap::new();
        sockets.insert(primary_id, primary);
        let mut modes = HashMap::new();
        modes.insert(primary_id, mode);

        let (tx, rx) = mpsc::channel(1024);

        Ok(Self {
            manager,
            primary_id,
            primary_remote: remote,
            sockets,
            modes,
            deficit: HashMap::new(),
            last_plan: Vec::new(),
            pending: HashMap::new(),
            forwarded: HashSet::new(),
            tx,
            rx,
            config,
        })
    }

    pub fn primary_path(&self) -> PathId {
        self.primary_id
    }

    /// Пути, по которым мы отправляем (свой сокет есть).
    pub fn egress_paths(&self) -> Vec<PathId> {
        let mut ids: Vec<PathId> = self
            .manager
            .active_paths()
            .into_iter()
            .filter(|(id, _)| self.sockets.contains_key(id))
            .map(|(id, _)| id)
            .collect();
        ids.sort_unstable();
        ids
    }

    /// Телеметрия путей (для тестов и наблюдаемости).
    pub fn manager(&self) -> &PathManager {
        &self.manager
    }

    /// Внести измеренный RTT пути (из зонда, ping'а или теста).
    pub fn record_rtt(&mut self, path_id: PathId, rtt_us: u64) {
        self.manager.record_rtt(path_id, rtt_us);
        // Телеметрия изменилась — план пересчитаем на следующем кадре.
        self.deficit.clear();
    }

    pub fn last_plan(&self) -> &[(PathId, u64)] {
        &self.last_plan
    }

    /// Адрес, который нужно объявить пиру для пути.
    ///
    /// Новый сокет биндится на `0.0.0.0:port`, а пиру нужен конкретный IP.
    /// Берём IP основного пути, а если он тоже неопределён (клиент биндится на
    /// `0.0.0.0`) — IP пира: именно туда мы и отправляем, значит и наш источник
    /// будет с этой стороны. Объявить `0.0.0.0:port` нельзя: пир зарегистрирует
    /// адрес, которого в природе нет, и наш реальный трафик уйдёт в `accept`.
    pub fn advertised_addr(&self, path_id: PathId) -> Option<SocketAddr> {
        let primary = self.manager.paths().get(&self.primary_id)?;
        let port = self.manager.paths().get(&path_id)?.local_addr.port();
        let ip = if primary.local_addr.ip().is_unspecified() {
            self.primary_remote.ip()
        } else {
            primary.local_addr.ip()
        };
        Some(SocketAddr::new(ip, port))
    }

    /// Новый путь: биндим сокет и готовим `PathChallenge`.
    ///
    /// Возвращённый кадр вызывающий обязан отправить **по основному пути** (он
    /// несёт адрес кандидата в расширении `PathAddress`), иначе пир не узнает,
    /// откуда ждать трафик.
    pub async fn open_path(&mut self, bind: &str) -> Result<(PathId, Frame)> {
        let socket = UdpSocket::bind(bind).await.map_err(Error::Io)?;
        let local = socket.local_addr().map_err(Error::Io)?;
        let remote = self.primary_remote;

        let (frame, path_id) = self.manager.create_path_challenge(local, remote)?;

        let socket = Arc::new(socket);
        self.sockets.insert(path_id, socket.clone());
        self.modes.insert(path_id, EgressMode::Addressed);
        self.pending.insert(path_id, Instant::now());
        self.spawn_forwarder(path_id, socket);
        self.deficit.clear();
        Ok((path_id, frame))
    }

    /// Принять путь, объявленный пиром (приём и атрибуция, без отправки).
    pub fn accept_challenge(
        &mut self,
        frame: &Frame,
        remote: SocketAddr,
    ) -> Result<(PathId, Frame)> {
        let local = self
            .manager
            .paths()
            .get(&self.primary_id)
            .map(|p| p.local_addr)
            .unwrap_or(remote);
        let (response, path_id) = self.manager.handle_path_challenge(frame, remote, local)?;
        Ok((path_id, response))
    }

    /// Пир подтвердил наш путь: активируем и меряем RTT.
    pub fn on_response(&mut self, frame: &Frame) -> Result<PathId> {
        let path_id = self.manager.handle_path_response(frame)?;
        if let Some(sent_at) = self.pending.remove(&path_id) {
            self.manager
                .record_rtt(path_id, sent_at.elapsed().as_micros() as u64);
        }
        // Появился новый путь — старый план больше не актуален.
        self.deficit.clear();
        Ok(path_id)
    }

    /// Читать датаграммы, пришедшие на собственные пути.
    pub fn rx(&mut self) -> &mut mpsc::Receiver<(PathId, Vec<u8>)> {
        &mut self.rx
    }

    /// Выбрать путь под датаграмму длиной `len`.
    ///
    /// `None` — мультипуть не активен (один путь): соединение отправляет как
    /// раньше, без `PathId`-расширения и без лишней арифметики.
    pub fn pick(&mut self, len: usize) -> Result<Option<Route>> {
        if self.egress_paths().len() < 2 {
            return Ok(None);
        }

        // Deficit round-robin: берём путь с максимальным накопленным дефицитом.
        // Если дефицита нет — пополняем планом и пробуем снова.
        let path_id = match self.choose_by_deficit() {
            Some(id) => id,
            None => {
                self.replan()?;
                match self.choose_by_deficit() {
                    Some(id) => id,
                    None => return Ok(None),
                }
            }
        };

        let socket = self
            .sockets
            .get(&path_id)
            .cloned()
            .ok_or_else(|| Error::InvalidState(format!("path {path_id} без сокета")))?;
        let mode = *self
            .modes
            .get(&path_id)
            .ok_or_else(|| Error::InvalidState(format!("path {path_id} без режима")))?;
        let remote = self
            .manager
            .paths()
            .get(&path_id)
            .map(|p| p.remote_addr)
            .ok_or_else(|| Error::InvalidState(format!("path {path_id} не зарегистрирован")))?;

        *self.deficit.entry(path_id).or_insert(0.0) -= len as f64;

        Ok(Some(Route {
            path_id,
            socket,
            mode,
            remote,
        }))
    }

    /// Путь с наибольшим положительным дефицитом (при равенстве — меньший id).
    fn choose_by_deficit(&self) -> Option<PathId> {
        let mut choice: Option<(PathId, f64)> = None;
        for (path_id, left) in &self.deficit {
            if *left <= 0.0 || !self.sockets.contains_key(path_id) {
                continue;
            }
            choice = match choice {
                Some((best_id, best_left))
                    if best_left > *left || (best_left == *left && best_id <= *path_id) =>
                {
                    Some((best_id, best_left))
                }
                _ => Some((*path_id, *left)),
            };
        }
        choice.map(|(id, _)| id)
    }

    /// Учесть успешную отправку по пути.
    pub fn on_sent(&mut self, path_id: PathId) {
        self.manager.record_send(path_id);
    }

    /// Учесть неудачную отправку: путь теряет кадр и уходит из текущего плана.
    pub fn on_loss(&mut self, path_id: PathId) {
        self.manager.record_loss(path_id);
        self.deficit.clear();
    }

    /// Атрибуция приёма: какой путь принёс кадр.
    pub fn observe(&mut self, frame: &Frame) -> Option<PathId> {
        let path_id = path_id_from_frame(frame)?;
        self.manager.record_receive(path_id);
        Some(path_id)
    }

    /// Пересчитать план окна по свежей телеметрии.
    fn replan(&mut self) -> Result<()> {
        // Записи исчезнувших путей убираем, но накопленный дефицит сохраняем:
        // доля, меньшая одного кадра, должна «дозреть» в следующих окнах, иначе
        // путь с 20% бюджета не получит ни одного кадра.
        let known: HashSet<PathId> = self.sockets.keys().copied().collect();
        self.deficit.retain(|path_id, _| known.contains(path_id));

        let chars: Vec<PathCharacteristics> = self
            .egress_paths()
            .into_iter()
            .filter_map(|path_id| {
                let state = self.manager.paths().get(&path_id)?;
                Some(PathCharacteristics::from_path_state(
                    state.id,
                    state,
                    self.config.ot.default_bandwidth_bps,
                    self.config.ot.default_cost_per_gb,
                ))
            })
            .collect();

        if chars.is_empty() {
            self.last_plan.clear();
            return Ok(());
        }

        let min_paths = self.config.ot.min_paths_for_ot.max(1);
        let plan: Vec<(PathId, u64)> = if chars.len() < min_paths {
            // OT «не включается» — весь бюджет самому дешёвому пути.
            chars
                .iter()
                .min_by(|a, b| {
                    a.per_byte_cost(1)
                        .partial_cmp(&b.per_byte_cost(1))
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .map(|c| vec![(c.path_id, self.config.window_bytes)])
                .unwrap_or_default()
        } else {
            let mut solver = OptimalTransportSolver::with_weights(
                self.config.ot.gains,
                self.config.ot.cost_weights(),
            );
            solver.solve(&chars, self.config.window_bytes)?
        };

        for (path_id, bytes) in &plan {
            if *bytes > 0 {
                *self.deficit.entry(*path_id).or_insert(0.0) += *bytes as f64;
            }
        }
        self.last_plan = plan;
        Ok(())
    }

    /// Читать свой путь в отдельной задаче: соединение ждёт всё в одном месте.
    fn spawn_forwarder(&mut self, path_id: PathId, socket: Arc<UdpSocket>) {
        if !self.forwarded.insert(path_id) {
            return;
        }
        let tx = self.tx.clone();
        let peer = self.primary_remote;
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                match socket.recv_from(&mut buf).await {
                    Ok((n, from)) if from == peer => {
                        if tx.send((path_id, buf[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                    // Чужой источник на нашем пути — не наш трафик.
                    Ok(_) => continue,
                    Err(_) => break,
                }
            }
        });
    }
}

/// `PathId` из расширения кадра, если оно есть.
pub fn path_id_from_frame(frame: &Frame) -> Option<PathId> {
    frame
        .extensions
        .iter()
        .find(|ext| ext.ext_type == ExtType::PathId && !ext.value.is_empty())
        .map(|ext| ext.value[0])
}

/// Адрес кандидата из расширения `PathAddress` (используется в `PathChallenge`).
pub fn path_address_from_frame(frame: &Frame) -> Option<SocketAddr> {
    frame
        .extensions
        .iter()
        .find(|ext| ext.ext_type == ExtType::PathAddress)
        .and_then(|ext| std::str::from_utf8(&ext.value).ok())
        .and_then(|s| s.parse::<SocketAddr>().ok())
}

/// Расширение с адресом кандидата (`ExtType::PathAddress`).
pub fn path_address_extension(addr: SocketAddr) -> Extension {
    Extension::new(ExtType::PathAddress, addr.to_string().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framing::Frame;

    fn cfg(window_bytes: u64) -> PathEgressConfig {
        PathEgressConfig {
            window_bytes,
            ..PathEgressConfig::default()
        }
    }

    async fn primary_egress(window_bytes: u64) -> PathEgress {
        let primary = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        PathEgress::new(
            7,
            primary,
            EgressMode::Addressed,
            "127.0.0.1:9".parse().unwrap(),
            cfg(window_bytes),
        )
        .unwrap()
    }

    /// Мультипутный egress с двумя путями (второй подтверждён `PathResponse`).
    async fn two_path_egress(window_bytes: u64) -> (PathEgress, PathId) {
        let mut egress = primary_egress(window_bytes).await;
        let (path_id, _challenge) = egress.open_path("127.0.0.1:0").await.unwrap();
        let nonce = egress
            .manager()
            .paths()
            .get(&path_id)
            .and_then(|p| p.challenge_nonce)
            .unwrap();
        egress
            .on_response(&Frame::path_response(0, path_id, nonce))
            .unwrap();
        (egress, path_id)
    }

    #[tokio::test]
    async fn single_path_does_not_route() {
        let mut egress = primary_egress(4096).await;
        assert!(
            egress.pick(100).unwrap().is_none(),
            "один путь — соединение обязано работать как раньше"
        );
    }

    #[tokio::test]
    async fn plan_uses_both_paths_and_favours_the_faster_one() {
        let (mut egress, path_id) = two_path_egress(4000).await;
        egress.record_rtt(0, 10_000);
        for _ in 0..40 {
            egress.record_rtt(path_id, 40_000);
        }

        let mut picks: HashMap<PathId, u64> = HashMap::new();
        for _ in 0..8 {
            if let Some(route) = egress.pick(1000).unwrap() {
                *picks.entry(route.path_id).or_insert(0) += 1;
            }
        }

        assert!(
            picks.contains_key(&0) && picks.contains_key(&path_id),
            "{picks:?}"
        );
        assert!(
            picks[&0] > picks[&path_id],
            "быстрый путь должен получить больше: {picks:?}"
        );
    }

    #[tokio::test]
    async fn sub_frame_share_is_not_lost_between_windows() {
        // Медленный путь получает долю меньше кадра: с обычным «оконным»
        // бюджетом он не отправил бы ничего, DRR обязан дождаться накопления.
        let (mut egress, slow) = two_path_egress(1_000).await;
        egress.record_rtt(0, 5_000);
        for _ in 0..40 {
            egress.record_rtt(slow, 45_000);
        }

        let mut used_slow = false;
        for _ in 0..40 {
            let picked = egress.pick(900).unwrap().map(|route| route.path_id);
            if picked == Some(slow) {
                used_slow = true;
                break;
            }
        }
        assert!(
            used_slow,
            "доля медленного пути должна дозреть, а не исчезнуть"
        );
    }

    #[tokio::test]
    async fn advertised_addr_never_uses_unspecified_ip() {
        // Клиент биндится на 0.0.0.0: объявлять пиру 0.0.0.0:port нельзя.
        let primary = Arc::new(UdpSocket::bind("0.0.0.0:0").await.unwrap());
        let mut egress = PathEgress::new(
            3,
            primary,
            EgressMode::Addressed,
            "127.0.0.1:9".parse().unwrap(),
            cfg(4096),
        )
        .unwrap();
        let (path_id, _challenge) = egress.open_path("0.0.0.0:0").await.unwrap();

        let advertised = egress.advertised_addr(path_id).unwrap();
        assert!(
            !advertised.ip().is_unspecified(),
            "объявлен неопределённый адрес: {advertised}"
        );
        assert_eq!(advertised.ip().to_string(), "127.0.0.1");
        assert_ne!(advertised.port(), 0);
    }

    #[test]
    fn path_address_extension_roundtrips() {
        let addr: SocketAddr = "10.0.0.7:4242".parse().unwrap();
        let mut frame = Frame::path_challenge(0, 3, 42);
        frame.add_extension(path_address_extension(addr));

        assert_eq!(path_address_from_frame(&frame), Some(addr));
        assert_eq!(path_id_from_frame(&frame), Some(3));
    }
}
