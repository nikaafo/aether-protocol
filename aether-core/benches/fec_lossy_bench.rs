//! Бенчмарк «до/после» для пилота: TTFT/TPOT токен-стрима **с FEC** против
//! **без FEC** на lossy-канале (Aether-RS «передача = декодирование»).
//!
//! Продающий аргумент: на канале с потерями X% голый транспорт теряет
//! сегменты (токены) и бамбует TTFT/TPOT, а erasure-FEC восстанавливает
//! каждый сегмент из любых K из N символов — поток не рвётся.
//!
//! Метрики на каждый уровень потерь:
//!   - delivered: доля сегментов, доставленных получателю (FEC-ON = 100%);
//!   - TTFT: время от первого кодирования до первого восстановленного сегмента;
//!   - TPOT: средний межсегментный интервал на получателе (стабильность).
//!
//! Запуск:
//! ```bash
//! LOSS=0.05 cargo bench -p aether-core --bench fec_lossy_bench
//! ```
//! `LOSS` (default 0.1) — доля теряемых символов на «канале» (эмуляция
//! через `incoming_frames` + детерминированный дроп, как в integration-тестах).
//! `LOSSES=0,0.05,0.1,0.2` — прогнать список уровней потерь за раз.
//! `ITERATIONS=N` (default 1) — число прогонов для усреднения метрик.
//!   При N>1 дроп рандомизируется (seed = iter+1), чтобы усреднение сглаживало
//!   квантование delivered (45%/20% при детерминированном дропе).
//!
//! Доставка сегментов имитирует потоковую генерацию токенов: символы
//! одного сегмента приходят «пакетом», между пакетами — задержка
//! `PACKET_GAP_MS` (10 мс). Так TTFT/TPOT не вырождаются в 0 при
//! мгновенной локальной инжекции.
//!
//! Для реального netem-loss поверх мультинода см. `infra/bench/netem.sh`.

use aether_core::{
    Config, Connection, ErasureFecConfig, Identity, Priority, RealtimeSegment, RealtimeStreamSpec,
};
use std::time::Duration;
use tokio::time::Instant;

const N_SEGMENTS: usize = 20;
const K: usize = 8;
const SYMBOL_SIZE: usize = 64;

/// Конфиг с FEC: k=8, symbol=64, R=1.5 → N=12 символов/сегмент.
fn fec_config() -> Config {
    Config {
        erasure: ErasureFecConfig {
            enabled: true,
            k: K,
            symbol_size: SYMBOL_SIZE,
            redundancy: 1.5,
            ..ErasureFecConfig::default()
        },
        ..Default::default()
    }
}

/// Конфиг без FEC («до»).
fn bare_config() -> Config {
    Config::default()
}

struct Scenario {
    fec_on: bool,
    loss_ratio: f64,
    /// {ttft_ms, tpot_ms} — None, если ни один сегмент не доставлен.
    ttft_ms: Option<f64>,
    tpot_ms: Option<f64>,
    /// Доля доставленных сегментов (0.0..1.0).
    delivered: f64,
}

/// Простой детерминированный PRNG (xorshift64) — без внешних зависимостей.
/// Нужен для рандомизации дропа между итерациями, чтобы усреднение
/// сглаживало квантование delivered (45%/20% при детерминированном дропе).
fn xorshift64(mut state: u64) -> u64 {
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    state
}

/// Детерминированный дроп `loss_ratio` кадров.
/// При seed=0 — равномерный дроп (как в оригинале, воспроизводимый).
/// При seed>0 — рандомизированный дроп на основе xorshift64, чтобы итерации
/// давали разный паттерн потерь и усреднение имело смысл.
fn drop_frames(
    frames: Vec<aether_core::Frame>,
    loss_ratio: f64,
    seed: u64,
) -> Vec<aether_core::Frame> {
    let n = frames.len();
    let drop_count = (n as f64 * loss_ratio).round() as usize;
    if drop_count == 0 {
        return frames;
    }
    if seed == 0 {
        // Равномерный детерминированный дроп (воспроизводимый, для отладки).
        frames
            .into_iter()
            .enumerate()
            .filter(|(i, _)| {
                let base = (i * drop_count) / n;
                let next = ((i + 1) * drop_count) / n;
                next == base
            })
            .map(|(_, f)| f)
            .collect()
    } else {
        // Рандомизированный дроп: перемешиваем индексы через xorshift64,
        // затем отбираем первые n - drop_count.
        let mut rng = seed;
        let keep = n - drop_count;
        let mut indices: Vec<usize> = (0..n).collect();
        // Частичная тасовка Фишера-Йетса (keep проходов) — достаточно для равномерного выбора.
        for i in 0..keep {
            rng = xorshift64(rng);
            let j = i + (rng as usize) % (n - i);
            indices.swap(i, j);
        }
        indices.truncate(keep);
        indices.sort_unstable(); // сохраняем порядок кадров (in-order доставка)
        indices.into_iter().map(|i| frames[i].clone()).collect()
    }
}
/// Прогнать один сценарий и измерить TTFT/TPOT + долю доставленных сегментов.
/// Async: вызывается внутри единого runtime с уже включёнными IO/таймерами.
/// `seed` — seed для рандомизации дропа (0 = детерминированный равномерный).
async fn run_scenario_async(
    fec_on: bool,
    loss_ratio: f64,
    seed: u64,
) -> Result<Scenario, aether_core::Error> {
    let cfg = if fec_on { fec_config() } else { bare_config() };
    let listener = Connection::bind("127.0.0.1:0", Identity::generate(), cfg.clone()).await?;
    let addr = listener.local_addr()?.to_string();

    // Сервер: принимает, открывает realtime-поток, кодирует N сегментов.
    let server = tokio::spawn(async move {
        let conn = listener.accept().await.expect("server: accept");
        let mut srv = conn;
        let spec = RealtimeStreamSpec {
            max_ooo: 16,
            max_latency_ms: 1000,
            cancel_token: 0xFEEC,
            erasure: None,
        };
        let sid = srv
            .open_realtime_stream(spec, Priority::default())
            .await
            .expect("server: open realtime");
        tokio::time::sleep(Duration::from_millis(150)).await;
        let mut all: Vec<aether_core::Frame> = Vec::new();
        for seq in 0u64..N_SEGMENTS as u64 {
            let seg = RealtimeSegment {
                sequence: seq,
                deadline_ms: u64::MAX,
                priority: 200,
                data: format!("tok-{seq}-{}", "x".repeat(32)).into_bytes(),
            };
            // FEC-ON → N=12 символов/сегмент; FEC-OFF → 1 data-фрейм.
            all.extend(srv.erasure_frames_for_segment(sid, &seg)?);
        }
        Ok::<Vec<_>, aether_core::Error>(all)
    });

    // Клиент: подключаемся и ждём регистрацию realtime-потока.
    let mut client = Connection::connect(&addr, bare_config()).await?;
    let deadline = Instant::now() + Duration::from_millis(1500);
    loop {
        if Instant::now() > deadline {
            break;
        }
        let pumped = tokio::time::timeout(Duration::from_millis(100), client.pump_once()).await;
        match pumped {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => break,
        }
        if client.streams_has_realtime(1) {
            break;
        }
    }

    // Забираем закодированные кадры, применяем потери.
    let all_frames = server.await.expect("server task panic")?;
    let all_count = all_frames.len();
    let kept = drop_frames(all_frames, loss_ratio, seed);
    let dbg = !std::env::var("DEBUG").unwrap_or_default().is_empty();
    if dbg {
        eprintln!(
            "[debug FEC={fec_on} loss={loss_ratio:.2}] all={all_count} kept={}",
            kept.len()
        );
    }

    // ── Доставка по сети: символы одного сегмента приходят «пакетом», ──
    // ── после каждого пакета — задержка `PACKET_GAP_MS` (эмуляция       ──
    // потоковой генерации токенов: время между выдачей сегментов).      ──
    // FEC-ON: N=12 символов на сегмент; FEC-OFF: 1 символ (= 1 кадр).
    let sym_per_seg = if fec_on { 12 } else { 1 };
    const PACKET_GAP_MS: u64 = 10;

    // Замеряем приход каждого сегмента. Каждый `pump_once` ограничен
    // таймаутом: на lossy-канале без FEC остальные сегменты «не доедут»,
    // и блокирующий `socket.recv` внутри pump_once не должен вешать bench.
    let start = Instant::now();
    let mut arrivals: Vec<f64> = Vec::new();
    let deadline = Instant::now() + Duration::from_millis(1500);
    let mut seen = 0usize;

    // Подбрасываем в очередь входящих кадры пачками, чтобы эмулировать
    // RTT/latency сети между пакетами (иначе все кадры придут разом).
    // `pump_once` разбирает ОДИН кадр за вызов, поэтому после каждой
    // пачки прокачиваем её целиком, и только потом делаем сетевую паузу.
    let mut offset = 0usize;
    // Сетевая задержка до первого пакета (иначе TTFT был бы 0).
    tokio::time::sleep(Duration::from_millis(PACKET_GAP_MS)).await;
    while seen < N_SEGMENTS && Instant::now() < deadline {
        if offset < kept.len() {
            let end = (offset + sym_per_seg).min(kept.len());
            let batch_len = end - offset;
            client.enqueue_incoming(kept[offset..end].to_vec());
            offset = end;
            // Прокачиваем все кадры пачки (каждый pump_once = 1 кадр).
            for _ in 0..batch_len {
                let pumped =
                    tokio::time::timeout(Duration::from_millis(100), client.pump_once()).await;
                match pumped {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => return Err(e),
                    Err(_) => break,
                }
                let segs = client.read_realtime_segments(1)?;
                for _seg in segs {
                    let ms = Instant::now().duration_since(start).as_millis() as f64;
                    arrivals.push(ms);
                    seen += 1;
                }
            }
            tokio::time::sleep(Duration::from_millis(PACKET_GAP_MS)).await;
        } else {
            // Все кадры доставлены, но ещё не все сегменты собраны
            // (FEC-OFF: невосстановимые потери застряли в in-order очереди).
            let pumped = tokio::time::timeout(Duration::from_millis(100), client.pump_once()).await;
            match pumped {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
            let segs = client.read_realtime_segments(1)?;
            for _seg in segs {
                let ms = Instant::now().duration_since(start).as_millis() as f64;
                arrivals.push(ms);
                seen += 1;
            }
        }
    }
    let delivered = seen as f64 / N_SEGMENTS as f64;
    if dbg {
        eprintln!(
            "[debug FEC={fec_on} loss={loss_ratio:.2}] delivered={seen}/{}",
            N_SEGMENTS
        );
    }

    let ttft = arrivals.first().copied();
    // TPOT = средний интервал между соседними arrivals.
    let tpot = if arrivals.len() >= 2 {
        let mut sum = 0.0;
        for i in 1..arrivals.len() {
            sum += arrivals[i] - arrivals[i - 1];
        }
        Some(sum / ((arrivals.len() - 1) as f64))
    } else {
        None
    };
    Ok(Scenario {
        fec_on,
        loss_ratio,
        ttft_ms: ttft,
        tpot_ms: tpot,
        delivered,
    })
}

/// Печать одной строки «до/после».
fn print_row(s: Scenario) {
    let fec = if s.fec_on { "FEC-ON " } else { "FEC-OFF" };
    let delivered_pct = s.delivered * 100.0;
    let ttft = s
        .ttft_ms
        .map(|v| format!("{v:.1}"))
        .unwrap_or_else(|| "—".to_string());
    let tpot = s
        .tpot_ms
        .map(|v| format!("{v:.1}"))
        .unwrap_or_else(|| "—".to_string());
    println!(
        "loss {:.0}% | {fec} | delivered {delivered_pct:.0}% | TTFT {ttft} ms | TPOT {tpot} ms",
        s.loss_ratio * 100.0
    );
}
/// Прогон пары «до/после» для одного уровня потерь с усреднением по
/// `iterations` итерациям (рандомизированный дроп, seed = iter+1).
/// При iterations=1 — seed=0 (детерминированный равномерный дроп, как было).
async fn run_pair(loss: f64, iterations: usize) {
    let iters = iterations.max(1);
    let mut sum_delivered = [0.0f64; 2]; // [off, on]
    let mut sum_ttft = [0.0f64; 2];
    let mut sum_tpot = [0.0f64; 2];
    let mut cnt_ttft = [0usize; 2];
    let mut cnt_tpot = [0usize; 2];

    for iter in 0..iters {
        // При 1 итерации — seed=0 (детерминированный, воспроизводимый).
        // При >1 — рандомизированный дроп, чтобы усреднение сглаживало квантование.
        let seed = if iters == 1 { 0 } else { iter as u64 + 1 };
        let off = run_scenario_async(false, loss, seed).await;
        let on = run_scenario_async(true, loss, seed).await;
        match (off, on) {
            (Ok(a), Ok(b)) => {
                for (s, idx) in [(a, 0), (b, 1)] {
                    sum_delivered[idx] += s.delivered;
                    if let Some(v) = s.ttft_ms {
                        sum_ttft[idx] += v;
                        cnt_ttft[idx] += 1;
                    }
                    if let Some(v) = s.tpot_ms {
                        sum_tpot[idx] += v;
                        cnt_tpot[idx] += 1;
                    }
                }
            }
            _ => {
                println!(
                    "loss {:.0}% iter {iter}: сценарий завершился ошибкой",
                    loss * 100.0
                );
            }
        }
    }

    let n = iters as f64;
    for (fec_on, idx) in [(false, 0), (true, 1)] {
        let delivered = sum_delivered[idx] / n;
        let ttft_ms = if cnt_ttft[idx] > 0 {
            Some(sum_ttft[idx] / cnt_ttft[idx] as f64)
        } else {
            None
        };
        let tpot_ms = if cnt_tpot[idx] > 0 {
            Some(sum_tpot[idx] / cnt_tpot[idx] as f64)
        } else {
            None
        };
        print_row(Scenario {
            fec_on,
            loss_ratio: loss,
            ttft_ms,
            tpot_ms,
            delivered,
        });
    }
    println!();
}

fn main() {
    // LOSS (default 0.10) — один уровень; LOSSES — список через запятую.
    let losses: Vec<f64> = std::env::var("LOSSES")
        .ok()
        .map(|v| v.split(',').filter_map(|s| s.trim().parse().ok()).collect())
        .unwrap_or_else(|| {
            vec![
                std::env::var("LOSS")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0.10),
            ]
        });

    // ITERATIONS (default 1) — число прогонов для усреднения метрик.
    // При >1 дроп рандомизируется (seed = iter+1), чтобы усреднение сглаживало
    // квантование delivered (45%/20% при детерминированном дропе).
    let iterations: usize = std::env::var("ITERATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async move {
        println!("== FEC до/после на lossy-канале (K={K}, symbol={SYMBOL_SIZE}) ==");
        if iterations > 1 {
            println!("(усреднение по {iterations} итерациям)");
        }
        println!(
            "{:<13} {:<10} {:<13} {:<10} {:<10}",
            "config", "loss", "delivered", "TTFT ms", "TPOT ms"
        );
        for loss in losses {
            run_pair(loss, iterations).await;
        }
    });
}
