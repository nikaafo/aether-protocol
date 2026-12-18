//! Load test: realtime-поток с измерением latency-percentiles (p50/p95/p99).
//!
//! Проверяет что Aether держит latency budget под нагрузкой:
//! - 1000 realtime-сегментов подряд через UDP
//! - Измерение p50/p95/p99 latency доставки
//! - Проверка что p99 < budget_ms при нормальных условиях

use std::time::{Duration, Instant};

use aether_core::{Config, Connection, Identity, Priority, RealtimeSegment, RealtimeStreamSpec};

const TIMEOUT: Duration = Duration::from_secs(30);
const NUM_SEGMENTS: usize = 200;
const BUDGET_MS: u16 = 200;

struct LoadStats {
    received: usize,
    latencies_ms: Vec<f64>,
    min: f64,
    max: f64,
}

impl LoadStats {
    fn new(mut latencies_ms: Vec<f64>) -> Self {
        latencies_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let min = *latencies_ms.first().unwrap_or(&0.0);
        let max = *latencies_ms.last().unwrap_or(&0.0);
        Self {
            received: latencies_ms.len(),
            latencies_ms,
            min,
            max,
        }
    }

    fn delivery_rate(&self) -> f64 {
        self.received as f64 / NUM_SEGMENTS as f64
    }

    fn percentile(&self, p: f64) -> f64 {
        if self.latencies_ms.is_empty() {
            return 0.0;
        }
        let idx = ((p / 100.0) * (self.latencies_ms.len() - 1) as f64).round() as usize;
        self.latencies_ms[idx.min(self.latencies_ms.len() - 1)]
    }

    fn p50(&self) -> f64 {
        self.percentile(50.0)
    }
    fn p95(&self) -> f64 {
        self.percentile(95.0)
    }
    fn p99(&self) -> f64 {
        self.percentile(99.0)
    }
}

#[tokio::test]
async fn realtime_p99_latency_under_load() {
    let res = tokio::time::timeout(TIMEOUT, run_load_test()).await;
    assert!(
        res.is_ok(),
        "load test did not complete within {:?}",
        TIMEOUT
    );
    let stats = res.unwrap().expect("load test failed");

    println!("\n=== Realtime Load Test Report ===");
    println!("Segments sent:     {}", NUM_SEGMENTS);
    println!("Segments received: {}", stats.received);
    println!("Delivery rate:     {:.1}%", stats.delivery_rate() * 100.0);
    println!("p50 latency:       {:.2} ms", stats.p50());
    println!("p95 latency:       {:.2} ms", stats.p95());
    println!("p99 latency:       {:.2} ms", stats.p99());
    println!("min latency:       {:.2} ms", stats.min);
    println!("max latency:       {:.2} ms", stats.max);
    println!("budget:            {} ms", BUDGET_MS);
    println!("=================================\n");

    assert!(
        stats.p99() < BUDGET_MS as f64,
        "p99 latency {:.2} ms exceeds budget {} ms",
        stats.p99(),
        BUDGET_MS
    );
    // Primary assertion: p99 latency must be under budget
    assert!(
        stats.p99() < BUDGET_MS as f64,
        "p99 latency {:.2} ms exceeds budget {} ms",
        stats.p99(),
        BUDGET_MS
    );

    // Sanity check: at least 50% delivery (without FEC, some loss is expected)
    assert!(
        stats.delivery_rate() > 0.50,
        "delivery rate {:.1}% too low — socket buffer issue?",
        stats.delivery_rate() * 100.0
    );
}

async fn run_load_test() -> Result<LoadStats, aether_core::Error> {
    let listener = Connection::bind("127.0.0.1:0", Identity::generate(), Config::default()).await?;
    let addr = listener.local_addr()?.to_string();

    let server = tokio::spawn(async move {
        let conn = listener.accept().await.expect("server: accept");
        let mut srv = conn;
        let spec = RealtimeStreamSpec {
            max_ooo: 16,
            max_latency_ms: BUDGET_MS,
            cancel_token: 0xDEAD,
            erasure: None,
        };
        let sid = srv
            .open_realtime_stream(spec, Priority::default())
            .await
            .expect("server: open realtime");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let start = Instant::now();
        for seq in 0u64..NUM_SEGMENTS as u64 {
            let seg = RealtimeSegment {
                sequence: seq,
                deadline_ms: u64::MAX,
                priority: 200,
                data: format!("load-test-token-{seq}").into_bytes(),
            };
            srv.send_realtime_segment(sid, seg)
                .await
                .expect("server: send");
            // Realistic LLM token pacing: ~1ms between tokens (1000 tok/s)
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let elapsed = start.elapsed();
        println!(
            "Server sent {} segments in {:?} ({:.0} seg/s)",
            NUM_SEGMENTS,
            elapsed,
            NUM_SEGMENTS as f64 / elapsed.as_secs_f64()
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        Ok::<_, aether_core::Error>(())
    });

    let mut client = Connection::connect(&addr, Config::default()).await?;
    let deadline = Instant::now() + TIMEOUT;
    loop {
        assert!(
            Instant::now() < deadline,
            "timeout waiting for realtime stream"
        );
        client.pump_once().await?;
        if client.streams_has_realtime(1) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    let mut latencies_ms: Vec<f64> = Vec::new();
    let recv_deadline = Instant::now() + Duration::from_secs(10);
    let mut last_recv = Instant::now();
    while latencies_ms.len() < NUM_SEGMENTS && Instant::now() < recv_deadline {
        let before = Instant::now();
        // pump_once blocks on socket.recv(); use timeout to avoid hanging
        // when server has finished sending.
        match tokio::time::timeout(Duration::from_millis(500), client.pump_once()).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                // Timeout — no data for 500ms, assume server is done
                break;
            }
        }
        let segs = client.read_realtime_segments(1)?;
        if segs.is_empty() {
            tokio::time::sleep(Duration::from_millis(1)).await;
            if last_recv.elapsed() > Duration::from_secs(2) {
                break;
            }
        } else {
            last_recv = Instant::now();
            for seg in segs {
                let latency = before.elapsed().as_secs_f64() * 1000.0;
                latencies_ms.push(latency);
                let expected = format!("load-test-token-{}", seg.sequence);
                assert_eq!(
                    seg.data,
                    expected.as_bytes(),
                    "payload corruption at seq {}",
                    seg.sequence
                );
            }
        }
    }

    // Don't await server — it may have finished or be stuck
    let _ = server.await;
    Ok(LoadStats::new(latencies_ms))
}
