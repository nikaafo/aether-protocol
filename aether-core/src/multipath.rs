//! Multi-path логика Aether Protocol
//!
//! Соединение Aether идентифицируется Connection ID, а не IP-адресом.
//! Это позволяет передавать данные через несколько сетевых путей одновременно.
//!
//! ## Механика
//!
//! 1. Клиент обнаруживает новый сетевой интерфейс (Wi-Fi → 5G)
//! 2. Клиент отправляет PathChallenge с нового адреса
//! 3. Сервер отвечает PathResponse — путь подтверждён
//! 4. Данные идут через все активные пути
//! 5. При отказе одного пути — переключение без разрыва соединения

use crate::crypto;
use crate::error::{Error, Result};
use crate::framing::{ExtType, Frame};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Instant;

/// Идентификатор пути (8 бит, 0–255)
pub type PathId = u8;

/// Состояние конкретного сетевого пути
#[derive(Debug, Clone)]
pub struct PathState {
    /// ID пути
    pub id: PathId,
    /// Локальный адрес (IP + порт)
    pub local_addr: SocketAddr,
    /// Адрес пира для этого пути
    pub remote_addr: SocketAddr,
    /// Активен ли путь
    pub active: bool,
    /// RTT в микросекундах (последнее измерение)
    pub rtt_us: u64,
    /// Потеряно пакетов на этом пути
    pub packets_lost: u64,
    /// Отправлено пакетов через этот путь
    pub packets_sent: u64,
    /// Принято кадров, помеченных этим `PathId` (атрибуция приёма)
    pub packets_received: u64,
    /// Время последней активности
    pub last_active: Instant,
    /// Nonce для проверки пути
    pub challenge_nonce: Option<u64>,
}

impl PathState {
    pub fn new(id: PathId, local_addr: SocketAddr, remote_addr: SocketAddr) -> Self {
        Self {
            id,
            local_addr,
            remote_addr,
            active: false,
            rtt_us: 0,
            packets_lost: 0,
            packets_sent: 0,
            packets_received: 0,
            last_active: Instant::now(),
            challenge_nonce: None,
        }
    }

    /// Оценка качества пути (меньше = лучше)
    pub fn quality_score(&self) -> f64 {
        if !self.active {
            return f64::MAX;
        }
        let rtt_ms = self.rtt_us as f64 / 1000.0;
        let loss_rate = if self.packets_sent > 0 {
            self.packets_lost as f64 / self.packets_sent as f64
        } else {
            0.0
        };
        // Комбинированная метрика: RTT + штраф за потери
        rtt_ms * (1.0 + loss_rate * 10.0)
    }
}

/// Менеджер мультипутевости
#[derive(Debug)]
pub struct PathManager {
    /// Все известные пути
    paths: HashMap<PathId, PathState>,
    /// Следующий доступный Path ID
    next_path_id: PathId,
    /// Основной путь (используется для handshake)
    pub primary_path_id: PathId,
    /// Максимальное количество одновременных путей
    max_paths: usize,
    /// Connection ID соединения
    connection_id: u64,
}

impl PathManager {
    /// Создать менеджер путей
    pub fn new(connection_id: u64, max_paths: usize) -> Self {
        Self {
            paths: HashMap::new(),
            next_path_id: 1,
            primary_path_id: 0,
            max_paths,
            connection_id,
        }
    }

    /// Зарегистрировать основной путь
    pub fn register_primary(&mut self, local_addr: SocketAddr, remote_addr: SocketAddr) -> PathId {
        let mut path = PathState::new(0, local_addr, remote_addr);
        path.active = true;
        self.paths.insert(0, path);
        self.primary_path_id = 0;
        0
    }

    /// Создать PathChallenge для нового пути
    pub fn create_path_challenge(
        &mut self,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
    ) -> Result<(Frame, PathId)> {
        if self.paths.len() >= self.max_paths {
            return Err(Error::FlowControl(format!(
                "Maximum paths reached: {}",
                self.max_paths
            )));
        }

        let path_id = self.next_path_id;
        self.next_path_id = self.next_path_id.wrapping_add(1);

        let nonce = crypto::generate_path_nonce();

        let mut path = PathState::new(path_id, local_addr, remote_addr);
        path.challenge_nonce = Some(nonce);
        path.last_active = Instant::now();
        self.paths.insert(path_id, path);

        let frame = Frame::path_challenge((self.connection_id >> 32) as u32, path_id, nonce);

        Ok((frame, path_id))
    }

    /// Обработать PathResponse (вызывается при получении ответа)
    pub fn handle_path_response(&mut self, frame: &Frame) -> Result<PathId> {
        let path_id = self.extract_path_id(frame)?;
        let nonce = if frame.payload.len() >= 8 {
            u64::from_be_bytes([
                frame.payload[0],
                frame.payload[1],
                frame.payload[2],
                frame.payload[3],
                frame.payload[4],
                frame.payload[5],
                frame.payload[6],
                frame.payload[7],
            ])
        } else {
            return Err(Error::ProtocolViolation(
                "PathResponse payload too short".to_string(),
            ));
        };

        let path = self
            .paths
            .get_mut(&path_id)
            .ok_or_else(|| Error::ProtocolViolation(format!("Unknown path ID: {}", path_id)))?;

        // Проверяем nonce
        if path.challenge_nonce != Some(nonce) {
            return Err(Error::Crypto(format!(
                "PathResponse nonce mismatch for path {}: expected {:?}, got {}",
                path_id, path.challenge_nonce, nonce
            )));
        }

        // Путь подтверждён
        path.active = true;
        path.challenge_nonce = None;
        path.last_active = Instant::now();

        tracing::info!(
            "Path {} activated: {:?} → {:?}",
            path_id,
            path.local_addr,
            path.remote_addr
        );
        Ok(path_id)
    }

    /// Обработать входящий PathChallenge (серверная сторона)
    pub fn handle_path_challenge(
        &mut self,
        frame: &Frame,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
    ) -> Result<(Frame, PathId)> {
        let path_id = self.extract_path_id(frame)?;
        let nonce = if frame.payload.len() >= 8 {
            u64::from_be_bytes([
                frame.payload[0],
                frame.payload[1],
                frame.payload[2],
                frame.payload[3],
                frame.payload[4],
                frame.payload[5],
                frame.payload[6],
                frame.payload[7],
            ])
        } else {
            return Err(Error::ProtocolViolation(
                "PathChallenge payload too short".to_string(),
            ));
        };

        // Создаём или обновляем путь
        let path = self
            .paths
            .entry(path_id)
            .or_insert_with(|| PathState::new(path_id, local_addr, remote_addr));
        path.remote_addr = remote_addr;
        path.last_active = Instant::now();

        // Создаём ответ
        let response = Frame::path_response((self.connection_id >> 32) as u32, path_id, nonce);

        // Помечаем путь как активный
        path.active = true;

        tracing::info!(
            "PathChallenge from {} accepted as path {}",
            remote_addr,
            path_id
        );
        Ok((response, path_id))
    }

    /// Деактивировать путь (при таймауте или ошибке)
    pub fn deactivate_path(&mut self, path_id: PathId) {
        if let Some(path) = self.paths.get_mut(&path_id) {
            path.active = false;
            tracing::warn!("Path {} deactivated (was: {:?})", path_id, path.remote_addr);
        }
    }

    /// Получить лучший активный путь для отправки
    pub fn best_path(&self) -> Option<(PathId, &PathState)> {
        self.paths
            .iter()
            .filter(|(_, p)| p.active)
            .min_by(|(_, a), (_, b)| {
                a.quality_score()
                    .partial_cmp(&b.quality_score())
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|(id, path)| (*id, path))
    }

    /// Получить все активные пути
    pub fn active_paths(&self) -> Vec<(PathId, &PathState)> {
        self.paths
            .iter()
            .filter(|(_, p)| p.active)
            .map(|(id, p)| (*id, p))
            .collect()
    }

    /// Read-only view of all known paths (used by optimal-transport planning).
    pub fn paths(&self) -> &HashMap<PathId, PathState> {
        &self.paths
    }

    /// Обновить статистику пути
    pub fn record_send(&mut self, path_id: PathId) {
        if let Some(path) = self.paths.get_mut(&path_id) {
            path.packets_sent += 1;
            path.last_active = Instant::now();
        }
    }

    pub fn record_loss(&mut self, path_id: PathId) {
        if let Some(path) = self.paths.get_mut(&path_id) {
            path.packets_lost += 1;
        }
    }

    /// Входящий трафик по пути: путь жив, даже если мы по нему не отправляли.
    ///
    /// Нужен для атрибуции приёма по `ExtType::PathId`: без него `check_timeouts`
    /// гасил бы путь, по которому идёт только приём.
    pub fn record_receive(&mut self, path_id: PathId) {
        if let Some(path) = self.paths.get_mut(&path_id) {
            path.packets_received += 1;
            path.last_active = Instant::now();
        }
    }

    pub fn record_rtt(&mut self, path_id: PathId, rtt_us: u64) {
        if let Some(path) = self.paths.get_mut(&path_id) {
            // Экспоненциальное сглаживание RTT
            if path.rtt_us == 0 {
                path.rtt_us = rtt_us;
            } else {
                path.rtt_us = (path.rtt_us as f64 * 0.875 + rtt_us as f64 * 0.125) as u64;
            }
        }
    }

    /// Проверить пути на таймаут и деактивировать просроченные
    pub fn check_timeouts(&mut self, timeout_ms: u64) {
        let now = Instant::now();
        for path in self.paths.values_mut() {
            if path.active && now.duration_since(path.last_active).as_millis() as u64 > timeout_ms {
                path.active = false;
                tracing::warn!("Path {} timed out", path.id);
            }
        }
    }

    /// Распределить `total_bytes` между активными путями алгоритмом
    /// **water-filling** (Aether-Math, модуль 5).
    ///
    /// Идея: «наливаем» трафик ровным слоем; путь, который достиг своей
    /// пропускной способности, перестаёт принимать воду, а остаток
    /// растекается по свободным путям.
    ///
    /// Пропускная способность пути оценивается по обратному RTT
    /// (эвристика BBR без зондирования):
    /// ```text
    /// capacity_i = k / rtt_i
    /// ```
    /// Вода поднимается до уровня `h`, пока не будут распределены все байты.
    ///
    /// Возвращает `Vec<(PathId, bytes)>` — сколько байт отправить по каждому
    /// пути. Сумма ≈ `total_bytes` (остаток округления добавляется первому).
    pub fn water_fill_allocation(&self, total_bytes: u64) -> Vec<(PathId, u64)> {
        let active: Vec<(PathId, &PathState)> = self.active_paths().into_iter().collect();

        if active.is_empty() {
            return vec![];
        }

        // Пропускные способности (байт/с), оцениваемые как k / rtt.
        let k = 1_000_000_000.0; // 1e9 масштабный коэффициент (подбирается к сети)
        let caps: Vec<f64> = active
            .iter()
            .map(|(_, p)| {
                if p.rtt_us > 0 {
                    k / p.rtt_us as f64
                } else {
                    k / 100_000.0 // дефолт 100ms
                }
            })
            .collect();

        // Вода: пока есть нераспределённые байты и свободные пути,
        // равномерно повышаем уровень fill, но не выше индивидуальной ёмкости.
        let mut fill = 0.0;
        let mut remaining = total_bytes as f64;
        let mut assigned: Vec<f64> = vec![0.0; active.len()];
        let mut saturated: Vec<bool> = vec![false; active.len()];

        while remaining > 0.0 {
            let mut free = 0;
            for s in &saturated {
                if !*s {
                    free += 1;
                }
            }
            if free == 0 {
                break; // все пути насыщены — остаток некуда деть
            }

            // Следующий уровень воды: минимальная ёмкость среди свободных путей.
            let mut next_cap = f64::MAX;
            for i in 0..active.len() {
                if !saturated[i] && caps[i] < next_cap {
                    next_cap = caps[i];
                }
            }
            let extra = next_cap - fill;
            if extra > 0.0 && remaining >= extra * free as f64 {
                // Вода доходит до следующей «полки»: насыщаются только пути
                // с ёмкостью, равной этому уровню; остальные продолжают
                // принимать воду на следующей итерации.
                fill = next_cap;
                remaining -= extra * free as f64;
                for i in 0..active.len() {
                    if !saturated[i] && caps[i] <= fill + 1e-9 {
                        assigned[i] = caps[i];
                        saturated[i] = true;
                    }
                }
            } else {
                // Воды меньше, чем до следующей полки: разливаем остаток поровну.
                let per = remaining / free as f64;
                for i in 0..active.len() {
                    if !saturated[i] {
                        assigned[i] = fill + per;
                    }
                }
                remaining = 0.0;
            }
        }

        // Конвертируем в целые байты: остаток (округление) отдаём первому пути.
        let mut out: Vec<(PathId, u64)> = vec![];
        let mut total_assigned = 0u64;
        for i in 0..active.len() {
            let bytes = assigned[i] as u64;
            out.push((active[i].0, bytes));
            total_assigned += bytes;
        }
        if total_assigned < total_bytes && !out.is_empty() {
            let extra = total_bytes - total_assigned;
            let (id, bytes) = &out[0];
            let new_id = *id;
            let new_bytes = *bytes + extra;
            out[0] = (new_id, new_bytes);
        }
        out
    }

    /// Суммарная пропускная способность всех активных путей (байт/с).
    /// Разбить `total_bps` между активными путями через **optimal transport**
    /// (min-cost allocation), с откатом на [`Self::water_fill_allocation`],
    /// если активных путей меньше двух.
    ///
    /// Обёртка нужна, чтобы у вызывающего был один вход в распределение рядом с
    /// water-filling: математика лежит в [`crate::optimal_transport`], и до этого
    /// её нельзя было достичь из API менеджера путей вообще.
    pub fn optimal_allocation(&self, total_bps: u64) -> Result<Vec<(PathId, u64)>> {
        let cfg = crate::optimal_transport::OptimalTransportConfig::default();
        crate::optimal_transport::optimal_transport_allocate(
            self,
            total_bps,
            cfg.latency_weight,
            cfg.loss_weight,
            cfg.cost_weight,
            cfg.min_paths_for_ot,
        )
    }

    pub fn total_capacity(&self) -> f64 {
        self.active_paths()
            .into_iter()
            .map(|(_, p)| {
                if p.rtt_us > 0 {
                    1_000_000_000.0 / p.rtt_us as f64
                } else {
                    1_000_000_000.0 / 100_000.0
                }
            })
            .fold(0.0, |acc, c| acc + c)
    }

    /// Извлечь Path ID из extensions фрейма
    fn extract_path_id(&self, frame: &Frame) -> Result<PathId> {
        for ext in &frame.extensions {
            if ext.ext_type == ExtType::PathId {
                if ext.value.is_empty() {
                    return Err(Error::ProtocolViolation(
                        "Empty PathId extension".to_string(),
                    ));
                }
                return Ok(ext.value[0]);
            }
        }
        Err(Error::ProtocolViolation(
            "Missing PathId extension".to_string(),
        ))
    }
}

// ────────────────────────────────────────────────────────────────────
// Tests
// ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn make_addr(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), port)
    }

    #[test]
    fn test_path_lifecycle() {
        let mut pm = PathManager::new(0xABCD, 4);

        // Регистрируем основной путь
        let primary = pm.register_primary(make_addr(9000), make_addr(9001));
        assert_eq!(primary, 0);

        // Создаём challenge для нового пути
        let (_challenge, path_id) = pm
            .create_path_challenge(make_addr(10000), make_addr(10001))
            .unwrap();
        assert!(path_id > 0);

        // Симулируем PathResponse
        let response = Frame::path_response(0, path_id, {
            let path = pm.paths.get(&path_id).unwrap();
            path.challenge_nonce.unwrap()
        });
        let confirmed = pm.handle_path_response(&response).unwrap();
        assert_eq!(confirmed, path_id);

        let active = pm.active_paths();
        assert_eq!(active.len(), 2); // primary + новый
    }

    #[test]
    fn test_handle_path_challenge() {
        let mut pm = PathManager::new(0xABCD, 4);

        let challenge = Frame::path_challenge(0, 5, 0xDEADBEEF);
        let (_response, path_id) = pm
            .handle_path_challenge(&challenge, make_addr(20001), make_addr(20000))
            .unwrap();

        assert_eq!(path_id, 5);
        assert!(pm.paths.get(&5).unwrap().active);
    }

    #[test]
    fn test_best_path_selection() {
        let mut pm = PathManager::new(0xABCD, 4);

        pm.register_primary(make_addr(9000), make_addr(9001));
        pm.record_rtt(0, 50_000); // 50ms RTT

        // Добавляем второй путь
        let (_ch, pid) = pm
            .create_path_challenge(make_addr(10000), make_addr(10001))
            .unwrap();
        pm.record_rtt(pid, 10_000); // 10ms RTT — быстрее

        // Симулируем ответ
        let nonce = pm.paths.get(&pid).unwrap().challenge_nonce.unwrap();
        let resp = Frame::path_response(0, pid, nonce);
        pm.handle_path_response(&resp).unwrap();

        let best = pm.best_path().unwrap();
        assert_eq!(best.0, pid); // Второй путь быстрее
    }

    #[test]
    fn test_timeout_deactivation() {
        let mut pm = PathManager::new(0xABCD, 4);
        pm.register_primary(make_addr(9000), make_addr(9001));

        // Проверяем с нулевым таймаутом — путь должен деактивироваться
        std::thread::sleep(std::time::Duration::from_millis(1));
        pm.check_timeouts(0);

        assert!(pm.active_paths().is_empty());
    }

    #[test]
    fn test_max_paths() {
        let mut pm = PathManager::new(0xABCD, 2);
        pm.register_primary(make_addr(9000), make_addr(9001)); // 0

        pm.create_path_challenge(make_addr(10000), make_addr(10001))
            .unwrap(); // 1
        let result = pm.create_path_challenge(make_addr(20000), make_addr(20001)); // должно отказать
        assert!(result.is_err());
    }

    #[test]
    fn test_water_fill_single_path_gets_everything() {
        let mut pm = PathManager::new(0xABCD, 4);
        pm.register_primary(make_addr(9000), make_addr(9001));
        pm.record_rtt(0, 50_000); // 50ms
        pm.paths.get_mut(&0).unwrap().active = true;

        let alloc = pm.water_fill_allocation(10_000);
        assert_eq!(alloc.len(), 1);
        assert_eq!(alloc[0].1, 10_000, "один путь получает весь объём");
    }

    #[test]
    fn test_water_fill_proportional_to_inverse_rtt() {
        let mut pm = PathManager::new(0xABCD, 4);
        pm.register_primary(make_addr(9000), make_addr(9001));
        // Путь 0 — 100ms, путь 1 — 10ms (в 10 раз быстрее).
        pm.record_rtt(0, 100_000);
        let (_ch, pid) = pm
            .create_path_challenge(make_addr(10000), make_addr(10001))
            .unwrap();
        pm.record_rtt(pid, 10_000);
        let nonce = pm.paths.get(&pid).unwrap().challenge_nonce.unwrap();
        let _resp = Frame::path_response(0, pid, nonce);
        pm.handle_path_response(&_resp).unwrap();

        // Суммарная ёмкость = k/10ms + k/100ms = 100000 + 10000 = 110000 байт/с.
        // Передаём ровно её — вода должна распределиться пропорционально.
        let alloc = pm.water_fill_allocation(110_000);
        let mut slow = 0.0;
        let mut fast = 0.0;
        for (id, bytes) in alloc {
            if id == 0 {
                slow = bytes as f64;
            } else {
                fast = bytes as f64;
            }
        }
        // Достаточный объём: вода прошла нижнюю полку (100ms путь) и
        // остаток ушёл в быстрый путь — быстрый должен получить больше.
        assert!(
            fast > slow * 5.0,
            "быстрый путь должен получать больше: slow={slow}, fast={fast}"
        );
    }

    #[test]
    fn test_water_fill_no_paths() {
        let pm = PathManager::new(0xABCD, 4);
        assert!(pm.water_fill_allocation(1000).is_empty());
    }

    #[test]
    fn test_water_fill_sum_preserved() {
        let mut pm = PathManager::new(0xABCD, 4);
        pm.register_primary(make_addr(9000), make_addr(9001));
        pm.record_rtt(0, 50_000);
        let (_ch, pid) = pm
            .create_path_challenge(make_addr(10000), make_addr(10001))
            .unwrap();
        pm.record_rtt(pid, 20_000);
        let nonce = pm.paths.get(&pid).unwrap().challenge_nonce.unwrap();
        let _resp = Frame::path_response(0, pid, nonce);
        pm.handle_path_response(&_resp).unwrap();

        let alloc = pm.water_fill_allocation(777);
        let sum = alloc.into_iter().fold(0u64, |acc, (_, b)| acc + b);
        assert_eq!(sum, 777, "water-filling должен сохранять сумму байт");
    }
}
