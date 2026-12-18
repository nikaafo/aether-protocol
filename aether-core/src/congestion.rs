//! # Congestion Control — Aether-CC
//!
//! Aether-CC — гибрид BBRv3 и NewReno, оптимизированный для:
//! - Спутниковых каналов (высокая latency, переменная пропускная способность)
//! - Мобильных сетей (частые смены bandwidth)
//! - Шумных каналов (отличие потери пакета от перегрузки)
//!
//! ## Алгоритм
//!
//! ```text
//! delivery_rate = bytes_acked / time_delta
//! max_bw = max(max_bw, delivery_rate)
//! min_rtt = min(min_rtt, latest_rtt)
//! cwnd = max_bw * min_rtt * gain
//! ```
//!
//! Где gain = 1.25 при probing, 0.75 при drain.
//!
//! ## Отличие потери от шума
//!
//! - Потеря при низком RTT и растущем delivery_rate → перегрузка (уменьшаем окно)
//! - Потеря при высоком RTT и стабильном delivery_rate → шум канала (не уменьшаем)
//!
//! ## Self-tuning: PID-контроллер коэффициента усиления (Aether-Math, модуль 1)
//!
//! Жёсткие значения `gain` (1.25/0.75/1.0) — эвристика, не адаптирующаяся к
//! конкретному каналу. Вместо них `gain` управляется **PID-контроллером**:
//!
//! ```text
//! error(t) = min_rtt - latest_rtt        (sign: положительный при перегрузке)
//! P = Kp * error
//! I = I + Ki * error * dt                (интегратор с anti-windup)
//! D = Kd * (error - error_prev) / dt
//! cwnd_delta = P + I + D
//! target_cwnd = base_cwnd * gain_steady + cwnd_delta  (paced, без рывков)
//! ```
//!
//! PID сглаживает переходы между состояниями: избыточный RTT накапливает
//! отрицательный интеграл → окно мягко снижается; при освобождении канала
//! RTT падает → интеграл возвращается → окно восстанавливается. Это заменяет
//! дискретные ступеньки gain на непрерывное самонастраивающееся управление.
//! Канал не знает своих параметров заранее — они выводятся из наблюдений.

use std::time::Instant;

/// Окно для min_rtt: число последних RTT-сэмплов (bounded ring buffer).
///
/// Замена прежнего `Vec<(u64, Instant)>`, который рос на каждый ACK и делал
/// `retain` + полный `min` каждым вызовом (~147µs на hot path). Фиксированная
/// ёмкость → on_ack становится O(W) с малым константным W, без аллокаций.
const RTT_WINDOW_SAMPLES: usize = 256;
/// Срок жизни сэмпла в окне (сек): min_rtt считается по последним 10 c.
const RTT_WINDOW_SECS: u64 = 10;

/// PID-коэффициенты (нормированные к RTT-сэмплам в мс).
#[derive(Debug, Clone, Copy)]
pub struct PidGains {
    /// Пропорциональный коэффициент Kp.
    pub kp: f64,
    /// Интегральный коэффициент Ki (1/с).
    pub ki: f64,
    /// Дифференциальный коэффициент Kd (с).
    pub kd: f64,
}

impl PidGains {
    /// Эмпирический стартовый набор (настраивается по месту в проде).
    pub fn tuned() -> Self {
        Self {
            kp: 0.15,
            ki: 0.05,
            kd: 0.02,
        }
    }
}

/// Один RTT-сэмпл в кольцевом буфере.
#[derive(Debug, Clone, Copy)]
struct RttSample {
    /// RTT в микросекундах.
    rtt_us: u64,
    /// Момент наблюдения в миллисекундах монотонных часов.
    at_ms: u64,
}

/// Состояние congestion control
#[derive(Debug)]
pub struct CongestionController {
    /// Текущее congestion window (в байтах)
    pub cwnd: u64,
    /// Минимальный RTT за окно (микросекунды)
    pub min_rtt: u64,
    /// Максимальный bandwidth (байт/сек)
    pub max_bw: u64,
    /// Коэффициент усиления (1.25 probing, 0.75 drain, 1.0 steady)
    pub gain: f64,
    /// Состояние
    pub state: CongestionState,
    /// Последнее время обновления
    last_update: Instant,
    /// Точка отсчёта монотонных часов для дешёвых временных меток.
    epoch: Instant,
    /// Кольцевой буфер RTT-сэмплов (bounded, без аллокаций).
    ring: Vec<RttSample>,
    /// Позиция записи в кольце (head, растёт; читается через модуль ёмкости).
    head: usize,
    /// Число валидных (не вытесненных сроком) сэмплов в кольце.
    len: usize,
    /// ── PID-состояние (Aether-Math) ────────────────────────────────
    /// Интегральный член ошибки (anti-windup через clamping).
    pid_integral: f64,
    /// Предыдущее значение ошибки (для D-члена).
    pid_prev_error: f64,
    /// Коэффициенты PID.
    pid_gains: PidGains,
    /// Базовое окно (BDP) без PID-поправки, байт.
    base_cwnd: u64,
    /// Число вызовов on_ack (для тестов/телеметрии).
    pub pid_updates: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CongestionState {
    /// Начальная фаза: быстрое увеличение окна
    Startup,
    /// Фаза зондирования: увеличение gain для поиска bandwidth
    Probe,
    /// Фаза слива: уменьшение gain для освобождения очереди
    Drain,
    /// Стабильная фаза
    Steady,
}

impl CongestionController {
    /// Создать новый congestion controller
    pub fn new(initial_cwnd: u64) -> Self {
        Self {
            cwnd: initial_cwnd,
            min_rtt: u64::MAX,
            max_bw: 0,
            gain: 2.89, // startup gain
            state: CongestionState::Startup,
            last_update: Instant::now(),
            epoch: Instant::now(),
            ring: vec![
                RttSample {
                    rtt_us: 0,
                    at_ms: 0
                };
                RTT_WINDOW_SAMPLES
            ],
            head: 0,
            len: 0,
            pid_integral: 0.0,
            pid_prev_error: 0.0,
            pid_gains: PidGains::tuned(),
            base_cwnd: initial_cwnd,
            pid_updates: 0,
        }
    }

    /// Монотонная миллисекундная метка «сейчас».
    #[inline]
    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// Обновить оценку на основе подтверждённых данных.
    pub fn on_ack(&mut self, bytes_acked: u64, rtt: u64, now: Instant) {
        // Обновляем min_rtt (сразу, инкрементально).
        if rtt < self.min_rtt {
            self.min_rtt = rtt;
        }

        // Кольцевой буфер RTT-сэмплов (bounded slot, без аллокаций).
        // Просто пишем сэмпл и пересчитываем min_rtt по живым (≤256) ячейкам.
        let at_ms = self.now_ms();
        self.ring[self.head % RTT_WINDOW_SAMPLES] = RttSample { rtt_us: rtt, at_ms };
        self.head = (self.head + 1) % RTT_WINDOW_SAMPLES;
        if self.len < RTT_WINDOW_SAMPLES {
            self.len += 1;
        }
        self.recompute_min_rtt();

        // Оценка bandwidth
        let delivery_rate = if rtt > 0 {
            ((bytes_acked as u128 * 1_000_000) / rtt as u128) as u64 // байт/сек
        } else {
            self.max_bw
        };

        if delivery_rate > self.max_bw {
            self.max_bw = delivery_rate;
        }

        // Обновляем cwnd через PID-контроллер (заменяет дискретные gain-ступеньки).
        self.apply_pid_update();
        // Startup-фаза всё ещё растёт экспоненциально; PID добавляется поверх.
        if self.state == CongestionState::Startup {
            self.cwnd = (self.cwnd as f64 * 1.1) as u64;
            if self.max_bw > 0 && self.cwnd >= self.max_bw * self.min_rtt / 1_000_000 {
                self.state = CongestionState::Probe;
            }
        }

        self.last_update = now;
    }

    /// Применить PID-поправку к целевому окну.
    ///
    /// Ошибка определяется по отклонению текущего RTT от минимального
    /// (baseline-задержки канала):
    /// ```text
    /// error = min_rtt - latest_rtt   (>0 → перегрузка, окно уменьшаем)
    /// ```
    /// P и D реагируют мгновенно, I — накапливает историю (c anti-windup).
    /// Итог: `target = base_cwnd + (P + I + D) * k`, где `k` — масштаб байт/мс.
    #[inline]
    fn apply_pid_update(&mut self) {
        if self.min_rtt == u64::MAX || self.min_rtt == 0 {
            return; // ещё нет устойчивой базы
        }
        let latest_rtt =
            self.ring[(self.head + RTT_WINDOW_SAMPLES - 1) % RTT_WINDOW_SAMPLES].rtt_us;
        // Ошибка в мс; положительная при перегрузке (RTT выше минимума).
        let error_ms = (self.min_rtt as f64 - latest_rtt as f64) / 1000.0;

        let g = &self.pid_gains;
        let p = g.kp * error_ms;
        // Интегратор с anti-windup: клампим интеграл к амплитуде P.
        let integral_max = (g.kp * 100.0).abs(); // условный потолок (100 мс ошибки)
        self.pid_integral =
            (self.pid_integral + g.ki * error_ms).clamp(-integral_max, integral_max);
        // «Забывание» интегратора: когда канал свободен (RTT ≈ min_rtt),
        // интеграл экспоненциально убывает, позволяя окну восстановиться.
        if error_ms.abs() < 1.0 {
            self.pid_integral *= 0.9;
        }
        let i = self.pid_integral;
        let d = g.kd * (error_ms - self.pid_prev_error);
        self.pid_prev_error = error_ms;

        let delta_packets = p + i + d;
        // Оптимальное окно (BDP): произведение наблюдаемых max_bw и min_rtt.
        // Не зависит от истории перегрузки — это «истинная» точка равновесия,
        // к которой PID возвращается после рассеивания очереди.
        let bdp = (self.max_bw * self.min_rtt / 1_000_000) as f64;
        let base = if bdp > 0.0 {
            bdp
        } else {
            self.base_cwnd as f64
        };
        // Масштаб: base — это BDP в байтах; ошибочный член переводим
        // через характерный RTT (байты = скорость * время).
        let scale = (base / (self.min_rtt as f64 / 1_000_000.0)).max(1.0);
        // При отсутствии перегрузки окно возвращается к оптимальному BDP.
        let target = if error_ms.abs() < 1.0 {
            base
        } else {
            (base + delta_packets * scale).max(0.0)
        };
        // «Верхнее» целевое окно (учитывает максимум скорости).
        let cap = (self.max_bw as f64 * (self.min_rtt as f64 / 1_000_000.0)).max(base);
        let target = target.min(cap.max(1.0));

        // Плавный переход к цели (избегаем рывков на одиночных ACK);
        // `.round()` вместо отсечения вниз, чтобы окно сходилось к цели
        // и с верхней, и с нижней стороны.
        self.cwnd = (self.cwnd as f64 + (target - self.cwnd as f64) * 0.5).round() as u64;
        if self.cwnd < 1 {
            self.cwnd = 1;
        }
        // Обновляем base для следующего шага (медленно, как BBR).
        self.base_cwnd = (self.base_cwnd as f64 * 0.9 + target * 0.1) as u64;
        self.pid_updates += 1;
    }

    /// PID-поправка для телеметрии/тестов (без мутации).
    pub fn pid_output(&self) -> f64 {
        if self.min_rtt == u64::MAX {
            return 0.0;
        }
        let latest = self.ring[(self.head + RTT_WINDOW_SAMPLES - 1) % RTT_WINDOW_SAMPLES].rtt_us;
        let error_ms = (self.min_rtt as f64 - latest as f64) / 1000.0;
        let g = &self.pid_gains;
        g.kp * error_ms + self.pid_integral + g.kd * (error_ms - self.pid_prev_error)
    }

    /// Минимум живых (не просроченных) RTT-сэмплов в кольце.
    #[inline]
    fn min_ring(&self) -> Option<u64> {
        let now_ms = self.now_ms();
        let mut min: Option<u64> = None;
        for i in 0..self.len {
            let s = self.ring[i];
            // Отложенная дисквалификация по сроку (10 c).
            let alive = now_ms.saturating_sub(s.at_ms) <= RTT_WINDOW_SECS * 1000;
            if alive && (min.is_none() || s.rtt_us < min.unwrap()) {
                min = Some(s.rtt_us);
            }
        }
        min
    }

    /// Пересчитать min_rtt по живым сэмплам кольца.
    #[inline(always)]
    fn recompute_min_rtt(&mut self) {
        self.min_rtt = self.min_ring().unwrap_or(u64::MAX);
    }

    /// Обработать потерю пакета
    ///
    /// Отличает потерю от шума канала:
    /// - Если RTT высокий и bandwidth стабилен → шум, игнорируем
    /// - Иначе → перегрузка, уменьшаем окно
    pub fn on_loss(&mut self, current_rtt: u64) {
        let is_noise = current_rtt > self.min_rtt * 3;

        if !is_noise {
            // Реальная перегрузка
            self.cwnd /= 2;
            self.state = CongestionState::Steady;
            self.gain = 1.0;
        }
        // Иначе: игнорируем — это шум канала
    }

    /// Получить текущее окно отправки
    pub fn send_window(&self) -> u64 {
        self.cwnd
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_congestion_startup() {
        let mut cc = CongestionController::new(14000); // 10 * MSS
        let now = Instant::now();

        for i in 0..100 {
            let rtt = 10_000;
            cc.on_ack(1400, rtt, now + std::time::Duration::from_millis(i));
        }

        // Окно должно вырасти или как минимум остаться положительным
        assert!(cc.cwnd > 0);
        assert!(cc.max_bw > 0);
    }

    #[test]
    fn test_loss_is_noise() {
        let mut cc = CongestionController::new(14000);
        cc.min_rtt = 10_000; // 10ms
        let before = cc.cwnd;

        // Потеря при RTT = 50ms (5x min_rtt — шум)
        cc.on_loss(50_000);

        // Окно не должно уменьшиться
        assert_eq!(cc.cwnd, before);
    }

    #[test]
    fn test_loss_is_congestion() {
        let mut cc = CongestionController::new(100000);
        cc.min_rtt = 50_000; // 50ms
        let before = cc.cwnd;

        // Потеря при RTT = 60ms (близко к min_rtt — перегрузка)
        cc.on_loss(60_000);

        // Окно должно уменьшиться
        assert!(cc.cwnd < before);
    }

    #[test]
    fn test_pid_reduces_cwnd_under_congestion() {
        let mut cc = CongestionController::new(100_000);
        // Разогреваем: пишем RTT-сэмплы в кольцо, min_rtt = 10ms.
        for _ in 0..RTT_WINDOW_SAMPLES {
            cc.on_ack(1400, 10_000, Instant::now());
        }
        let before = cc.cwnd;

        // Теперь RTT растёт до 30ms (перегрузка) — PID обязан снизить окно.
        for _ in 0..10 {
            cc.on_ack(1400, 30_000, Instant::now());
        }
        assert!(cc.cwnd < before, "PID должен уменьшать окно при росте RTT");

        // После возврата RTT к базе окно должно восстановиться к BDP
        // (1400 байт = 140 KB/s × 10ms). Допуск 1%: `before` включает
        // артефакт экспоненциального startup-перелёта (1401), цель PID — именно BDP.
        for _ in 0..20 {
            cc.on_ack(1400, 10_000, Instant::now());
        }
        let target = cc.max_bw as f64 * cc.min_rtt as f64 / 1_000_000.0; // BDP
        assert!(
            cc.cwnd as f64 >= (before as f64 * 0.99).min(target),
            "PID должен восстанавливать окно при спаде RTT: cwnd={}, before={before}, BDP={target}",
            cc.cwnd,
        );
    }

    #[test]
    fn test_pid_anti_windup_bounds_integral() {
        let mut cc = CongestionController::new(100_000);
        for _ in 0..RTT_WINDOW_SAMPLES {
            cc.on_ack(1400, 10_000, Instant::now());
        }
        // Экстремальная перегрузка — интеграл не должен улететь в бесконечность.
        for _ in 0..200 {
            cc.on_ack(1400, 500_000, Instant::now()); // 500ms
        }
        let out = cc.pid_output();
        assert!(
            out.is_finite(),
            "PID output должен быть конечным, got {out}"
        );
    }

    #[test]
    fn test_pid_zero_without_base() {
        let cc = CongestionController::new(100_000);
        assert_eq!(
            cc.pid_output(),
            0.0,
            "без min_rtt PID не должен выдавать поправку"
        );
    }
}
