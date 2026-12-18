//! # Erasure Engine (Aether-RS, модуль 1)
//!
//! Систематический erasure-код класса Reed-Solomon (арифметика над полем Галуа
//! GF(2⁸), порождающий полином x⁸+x⁴+x³+x²+1, примитивный элемент α = 2).
//!
//! Следует принципу модуля: **«передача = декодирование»**:
//!
//! ```text
//! N фрагментов (N = K × 1.2–1.8)  →  из ЛЮБЫХ K фрагментов декодируется полный поток
//! ```
//!
//! При потере до (N − K) фрагментов приёмник **не запрашивает повторно и не ждёт
//! RTT**: данные восстанавливаются локально. Это конструктивное исключение
//! отказа, а не реакция на него (см. `spec/aether-rsli-00.md`).
//!
//! ## Почему систематический код
//!
//! Первые `K` символов равны исходным. Если потерь нет — передача сводится к
//! копированию, декодер не задействуется. Erasure-восстановление включается
//! тогда, когда `получено < K` символов.
//!
//! ## Параметры
//!
//! | Параметр       | Значение                          |
//! |----------------|-----------------------------------|
//! | Класс кода     | систематический RS (MDS)          |
//! | Поле           | GF(2⁸), полином 0x11D, α = 2      |
//! | `K`            | 1..=255                           |
//! | `N` = ⌈K·R⌉   | K..=255                           |
//! | R              | 1.2–1.8 (default 1.5)             |
//! | Символ         | 64–1024 байт (default 256)        |
//! | Блок           | ≤ 64 КиБ                          |
//!
//! ## Порождающая матрица
//!
//! ```text
//! G = [ I_K | C ],   C[r][j] = (x_r ⊕ y_j)⁻¹
//! ```
//!
//! `C` — матрица Коши над GF(2⁸): x_r = r (0..N−K), y_j = 255 − j (0..K),
//! множества координат не пересекаются. Любая квадратная подматрица матрицы
//! Коши обратима, поэтому любые **K из N** символов восстанавливают блок
//! (свойство MDS-кода).

use crate::error::{Error, Result};

// ────────────────────────────────────────────────────────────────────────────
// Параметры
// ────────────────────────────────────────────────────────────────────────────

/// Максимальное число исходных символов в блоке (совпадает с ограничением
/// спецификации Aether-RS: `MAX_K = 255`).
pub const MAX_K: usize = 255;

/// Максимум общего числа символов (K + repair ≤ 255 — ограничение поля GF(2⁸)).
pub const MAX_N: usize = 255;

/// Минимальный размер символа.
pub const MIN_SYMBOL_SIZE: usize = 64;
/// Максимальный размер символа.
pub const MAX_SYMBOL_SIZE: usize = 1024;
/// Максимальный размер кодируемого блока (64 КиБ).
pub const MAX_BLOCK_SIZE: usize = 64 * 1024;

/// Примитивный элемент поля GF(2⁸).
/// Примитивный полином: x⁸ + x⁴ + x³ + x² + 1 (0x11D).
const GF_PRIMITIVE_POLY: u16 = 0x11D;

/// Таблица возведения α в степень (с дублированием периода для удешевления
/// индексации).
const fn build_exp_table() -> [u8; 512] {
    let mut exp = [0u8; 512];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= GF_PRIMITIVE_POLY;
        }
        i += 1;
    }
    let mut i = 0;
    while i < 255 {
        exp[i + 255] = exp[i];
        i += 1;
    }
    exp
}

/// Возведение α.
const EXP_TABLE: [u8; 512] = build_exp_table();

/// Таблица логарифмов (индекс — элемент поля, значение — показатель степени).
const fn build_log_table() -> [u8; 256] {
    let mut log = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        log[i] = 0u8.wrapping_sub(1);
        i += 1;
    }
    let mut i = 0;
    while i < 255 {
        log[EXP_TABLE[i] as usize] = i as u8;
        i += 1;
    }
    log
}

const LOG_TABLE: [u8; 256] = build_log_table();

/// Умножение в GF(2⁸).
#[inline]
pub fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    EXP_TABLE[(LOG_TABLE[a as usize] as usize + LOG_TABLE[b as usize] as usize) % 255]
}

/// α^e (e ≥ 0).
#[inline]
pub fn gf_pow(e: u32) -> u8 {
    EXP_TABLE[(e % 255) as usize]
}

/// Обратный элемент (для a ≠ 0).
#[inline]
pub fn gf_inv(a: u8) -> u8 {
    debug_assert!(a != 0, "gf_inv(0) не определён");
    EXP_TABLE[255 - LOG_TABLE[a as usize] as usize]
}

/// Сложение в GF(2⁸) — XOR.
#[inline]
pub fn gf_add(a: u8, b: u8) -> u8 {
    a ^ b
}

// ────────────────────────────────────────────────────────────────────────────
// Типы данных
// ────────────────────────────────────────────────────────────────────────────
/// Индекс символа в блоке:
/// - `0..K` — исходный (систематическая часть);
/// - `K..N` — избыточный (repair).
pub type SymbolIndex = u8;

/// Один закодированный символ (фрагмент), передаваемый как транспортная единица.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErasureSymbol {
    /// Индекс символа в блоке.
    pub index: SymbolIndex,
    /// Данные символа, всегда длины `symbol_size`.
    pub data: Vec<u8>,
}

/// Конфигурация кодека.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ErasureConfig {
    /// Число исходных символов K.
    pub source_symbols: usize,
    /// Размер символа в байтах.
    pub symbol_size: usize,
    /// Коэффициент избыточности R (1.0–2.0). N = ⌈K × R⌉.
    ///
    /// В базе значение фиксированное (default 1.5). При включённом
    /// `AdaptiveFec` поле `redundancy` пересчитывается адаптивно (Aether-Math,
    /// модуль 4) — см. `ErasureConfig::with_adaptive_redundancy`.
    pub redundancy: f64,
}

impl Default for ErasureConfig {
    fn default() -> Self {
        Self {
            source_symbols: 64,
            symbol_size: 256,
            redundancy: 1.5,
        }
    }
}

impl ErasureConfig {
    /// Полное число символов N = ⌈K × R⌉.
    pub fn total_symbols(&self) -> usize {
        let n = (self.source_symbols as f64 * self.redundancy).ceil() as usize;
        n.clamp(self.source_symbols, MAX_N)
    }

    /// Проверка параметров по спецификации.
    pub fn validate(&self) -> Result<()> {
        if self.source_symbols == 0 || self.source_symbols > MAX_K {
            return Err(Error::InvalidState(format!(
                "ErasureConfig: source_symbols должен быть в 1..={MAX_K}"
            )));
        }
        if self.symbol_size < MIN_SYMBOL_SIZE || self.symbol_size > MAX_SYMBOL_SIZE {
            return Err(Error::InvalidState(format!(
                "ErasureConfig: symbol_size должен быть в {MIN_SYMBOL_SIZE}..={MAX_SYMBOL_SIZE}"
            )));
        }
        if !(1.0..=2.0).contains(&self.redundancy) {
            return Err(Error::InvalidState(
                "ErasureConfig: redundancy должна быть в 1.0..=2.0".into(),
            ));
        }
        if self.source_symbols * self.symbol_size > MAX_BLOCK_SIZE {
            return Err(Error::InvalidState(format!(
                "ErasureConfig: блок {} байт превышает MAX_BLOCK_SIZE = {MAX_BLOCK_SIZE}",
                self.source_symbols * self.symbol_size
            )));
        }
        Ok(())
    }

    /// Применить адаптивный коэффициент избыточности (Aether-Math, модуль 4).
    ///
    /// `AdaptiveFec::target_redundancy()` возвращает долю дополнительных
    /// repair-символов (0..=max_overhead). Итоговый R = 1 + overhead, что
    /// соответствует N = ⌈K·(1+overhead)⌉.
    ///
    /// Возвращает копию конфигурации с обновлённой `redundancy`.
    /// Минимальный R = 1.0 (без избыточности) — код становится pure-erasure,
    /// когда канал чистый.
    pub fn with_adaptive_redundancy(&self, overhead: f64) -> Self {
        let r = (1.0 + overhead).clamp(1.0, 2.0);
        Self {
            source_symbols: self.source_symbols,
            symbol_size: self.symbol_size,
            redundancy: r,
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Кодировщик
// ────────────────────────────────────────────────────────────────────────────

/// Систематический кодировщик (RS-код).
#[derive(Debug, Clone)]
pub struct ErasureEncoder {
    config: ErasureConfig,
    n: usize,
}

impl ErasureEncoder {
    /// Создать кодировщик. Ошибка при невалидной конфигурации.
    pub fn new(config: ErasureConfig) -> Result<Self> {
        config.validate()?;
        let n = config.total_symbols();
        Ok(Self { config, n })
    }

    /// Кодировщик с параметрами по умолчанию.
    pub fn default_encoder() -> Self {
        Self::new(ErasureConfig::default()).expect("дефолтная конфигурация валидна")
    }

    /// K.
    pub fn k(&self) -> usize {
        self.config.source_symbols
    }

    /// N.
    pub fn n(&self) -> usize {
        self.n
    }

    /// Размер блока в байтах.
    pub fn block_size(&self) -> usize {
        self.config.source_symbols * self.config.symbol_size
    }

    /// Размер символа.
    pub fn symbol_size(&self) -> usize {
        self.config.symbol_size
    }

    /// Коэффициенты repair-строки `repair_index` (0..N−K): матрица Коши.
    fn repair_row(&self, repair_index: usize) -> Vec<u8> {
        cauchy_row(repair_index as u8, self.config.source_symbols)
    }

    /// Кодировщик с адаптивной избыточностью (Aether-Math, модуль 4).
    ///
    /// Берёт текущий `ErasureConfig` и возвращает новый кодировщик с
    /// `redundancy = 1 + overhead`, пересчитанным N. Это позволят держать
    /// один пул кодировщиков и подстраивать избыточность под живой уровень
    /// потерь без пересоздания конфигурации вручную.
    pub fn with_redundancy(&self, overhead: f64) -> Result<Self> {
        Self::new(self.config.with_adaptive_redundancy(overhead))
    }

    /// Закодировать блок (длина должна быть равна `k × symbol_size`).
    ///
    /// Возвращает N символов: первые K — исходные (систематические),
    /// остальные — избыточные линейные комбинации.
    pub fn encode(&self, block: &[u8]) -> Result<Vec<ErasureSymbol>> {
        let k = self.config.source_symbols;
        let s = self.config.symbol_size;
        if block.len() != self.block_size() {
            return Err(Error::InvalidState(format!(
                "ErasureEncoder: длина блока {} != k*s = {}",
                block.len(),
                self.block_size()
            )));
        }

        let mut out = Vec::with_capacity(self.n);
        for i in 0..k {
            out.push(ErasureSymbol {
                index: i as SymbolIndex,
                data: block[i * s..(i + 1) * s].to_vec(),
            });
        }
        for r in 0..self.n - k {
            let row = self.repair_row(r);
            let mut sym = vec![0u8; s];
            for (j, a) in row.iter().enumerate() {
                if *a == 0 {
                    continue;
                }
                let src = &block[j * s..(j + 1) * s];
                for (o, b) in src.iter().enumerate() {
                    sym[o] ^= gf_mul(*a, *b);
                }
            }
            out.push(ErasureSymbol {
                index: (k + r) as SymbolIndex,
                data: sym,
            });
        }
        Ok(out)
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Декодер
// ────────────────────────────────────────────────────────────────────────────
/// Декодирование: из любых ≥K полученных символов восстанавливает полный блок.
///
/// Лёгкий путь: все K исходных символов получены → просто собираем их.
/// Тяжёлый путь: часть исходных потеряна → решаем систему линейных уравнений
/// над GF(2⁸) (гауссово исключение) по repair-символам.
pub fn decode(encoded_symbols: &[ErasureSymbol], k: usize, symbol_size: usize) -> Result<Vec<u8>> {
    if k == 0 || k > MAX_K {
        return Err(Error::InvalidState(
            "decode: K должно быть в 1..=255".into(),
        ));
    }
    if !(MIN_SYMBOL_SIZE..=MAX_SYMBOL_SIZE).contains(&symbol_size) {
        return Err(Error::InvalidState(format!(
            "decode: symbol_size должен быть в {MIN_SYMBOL_SIZE}..={MAX_SYMBOL_SIZE}"
        )));
    }
    if k * symbol_size > MAX_BLOCK_SIZE {
        return Err(Error::InvalidState("decode: блок больше 64 КиБ".into()));
    }
    if encoded_symbols.len() < k {
        return Err(Error::ErasureInsufficient {
            available: encoded_symbols.len(),
            required: k,
        });
    }

    // 1) Уникальность по индексу + проверка размеров символов.
    let mut unique: Vec<&ErasureSymbol> = Vec::with_capacity(encoded_symbols.len());
    for s in encoded_symbols {
        if s.data.len() != symbol_size {
            return Err(Error::ProtocolViolation(
                "decode: символ с неверным размером".into(),
            ));
        }
        if !unique.iter().any(|u| u.index == s.index) {
            unique.push(s);
        }
    }
    if unique.len() < k {
        return Err(Error::ErasureInsufficient {
            available: unique.len(),
            required: k,
        });
    }

    // 2) Разделяем на полученные исходники и repair-символы.
    let mut collected_sources = vec![None::<Vec<u8>>; k];
    let mut repairs: Vec<&ErasureSymbol> = Vec::new();
    for s in &unique {
        if s.index < k as SymbolIndex {
            collected_sources[s.index as usize] = Some(s.data.clone());
        } else {
            repairs.push(s);
        }
    }

    let missing_positions: Vec<usize> =
        (0..k).filter(|i| collected_sources[*i].is_none()).collect();
    if missing_positions.is_empty() {
        // Нет потерь — обычное копирование (быстрый путь для стабильных сетей).
        let mut block = Vec::with_capacity(k * symbol_size);
        for src in collected_sources.into_iter().flatten() {
            block.extend_from_slice(&src);
        }
        return Ok(block);
    }

    // 3) Строим систему из m = number_of_missing уравнения по repair-символам.
    let m = missing_positions.len();
    let mut a: Vec<Vec<u8>> = Vec::with_capacity(m);
    let mut b: Vec<Vec<u8>> = Vec::with_capacity(m);

    for rep in &repairs {
        if a.len() == m {
            break;
        }
        let row = repair_row_for(rep.index, k);
        let sub_row: Vec<u8> = missing_positions.iter().map(|&j| row[j]).collect();

        // Правая часть: repair-символ МИНУС вклад известных исходных символов.
        // repair = Σ_{всех j} C[r][j]·src_j, поэтому для полученных src_j
        // их вклад надо исключить, иначе система решается неверно.
        let mut rhs = rep.data.clone();
        for (j, src) in collected_sources.iter().enumerate() {
            if let Some(data) = src {
                let c = row[j];
                if c != 0 {
                    for (o, sb) in data.iter().enumerate() {
                        rhs[o] ^= gf_mul(c, *sb);
                    }
                }
            }
        }

        // Проверяем линейную независимость (по рангу) новой строки.
        a.push(sub_row);
        if gauss_rank(&a) < a.len() {
            a.pop();
            continue;
        }
        b.push(rhs);
    }

    if a.len() < m {
        return Err(Error::ErasureInsufficient {
            available: unique.len(),
            required: k,
        });
    }

    // 4) По-байтовое гауссово исключение [A | B].
    let mut recovered = vec![vec![0u8; symbol_size]; m];
    for byte_col in 0..symbol_size {
        let mut aug: Vec<Vec<u8>> = a.clone();
        for (r, rhs) in b.iter().enumerate() {
            aug[r].push(rhs[byte_col]);
        }
        let x = gauss_solve(&aug)
            .ok_or_else(|| Error::Internal("Erasure decode: вырожденная матрица".into()))?;
        for (i, v) in x.iter().enumerate() {
            recovered[i][byte_col] = *v;
        }
    }

    // 5) Собираем блок в исходном порядке исходных символов.
    let mut block = Vec::with_capacity(k * symbol_size);
    for (pos, src) in collected_sources.iter().enumerate() {
        match src {
            Some(data) => block.extend_from_slice(data),
            None => {
                let mi = missing_positions
                    .iter()
                    .position(|&p| p == pos)
                    .expect("missing-позиция найдена");
                block.extend_from_slice(&recovered[mi]);
            }
        }
    }
    Ok(block)
}

/// Строка матрицы Коши для repair-номера `r`: C[r][j] = (x_r ⊕ y_j)⁻¹,
/// где x_r = r (0..N−K), y_j = 255 − j (j ∈ 0..K). Множества x и y не
/// пересекаются, поэтому x_r ⊕ y_j ≠ 0. Любая квадратная подматрица матрицы
/// Коши обратима ⇒ код MDS: любые K из N символов восстанавливают блок.
fn cauchy_row(r: u8, k: usize) -> Vec<u8> {
    debug_assert!(k + r as usize <= MAX_N, "repair-индекс вне поля GF(2⁸)");
    (0..k)
        .map(|j| gf_inv(r ^ 255u8.wrapping_sub(j as u8)))
        .collect()
}

/// Коэффициенты repair-строки по индексу символа потока (`symbol_index = K + r`).
///
/// Важно: декодер обязан использовать ту же строку, что и кодировщик,
/// поэтому из индекса потока вычитается K.
fn repair_row_for(symbol_index: u8, k: usize) -> Vec<u8> {
    cauchy_row(symbol_index - k as u8, k)
}

/// Ранг матрицы над GF(2⁸) (гауссово исключение без rhs).
fn gauss_rank(mat: &[Vec<u8>]) -> usize {
    if mat.is_empty() || mat[0].is_empty() {
        return 0;
    }
    let rows = mat.len();
    let cols = mat[0].len();
    let mut m: Vec<Vec<u8>> = mat.to_vec();
    let mut rank = 0usize;
    let mut row = 0usize;
    for col in 0..cols {
        let sel = m[row..rows]
            .iter()
            .position(|r| r[col] != 0)
            .map(|pos| pos + row);
        if let Some(s) = sel {
            m.swap(row, s);
            let inv = gf_inv(m[row][col]);
            for v in m[row][col..cols].iter_mut() {
                *v = gf_mul(*v, inv);
            }
            for r in 0..rows {
                if r != row && m[r][col] != 0 {
                    let f = m[r][col];
                    let pivot: Vec<u8> = m[row][col..cols].to_vec();
                    for (v, p) in m[r][col..cols].iter_mut().zip(pivot) {
                        *v ^= gf_mul(f, p);
                    }
                }
            }
            rank += 1;
            row += 1;
        }
    }
    rank
}

/// Решение квадратной системы [A|b] полным исключением (rref).
fn gauss_solve(aug: &[Vec<u8>]) -> Option<Vec<u8>> {
    let n = aug.len();
    if n == 0 {
        return Some(Vec::new());
    }
    let mut m: Vec<Vec<u8>> = aug.to_vec();
    for col in 0..n {
        let piv = m[col..n]
            .iter()
            .position(|r| r[col] != 0)
            .map(|pos| pos + col);
        let piv = piv?;
        m.swap(col, piv);
        let inv = gf_inv(m[col][col]);
        for v in m[col][col..=n].iter_mut() {
            *v = gf_mul(*v, inv);
        }
        for r in 0..n {
            if r != col && m[r][col] != 0 {
                let f = m[r][col];
                let pivot: Vec<u8> = m[col][col..=n].to_vec();
                for (v, p) in m[r][col..=n].iter_mut().zip(pivot) {
                    *v ^= gf_mul(f, p);
                }
            }
        }
    }
    Some((0..n).map(|i| m[i][n]).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    fn cfg(k: usize, sym: usize, r: f64) -> ErasureConfig {
        ErasureConfig {
            source_symbols: k,
            symbol_size: sym,
            redundancy: r,
        }
    }

    #[test]
    fn test_systematic_no_loss() {
        let enc = ErasureEncoder::new(cfg(8, 256, 1.5)).unwrap();
        let block: Vec<u8> = (0..enc.block_size()).map(|i| i as u8).collect();
        let symbols = enc.encode(&block).unwrap();
        assert_eq!(symbols.len(), enc.n());
        // Первые K — исходные байт-в-байт.
        assert_eq!(symbols[0].data, &block[..256]);
        let decoded = decode(&symbols[..8], 8, 256).unwrap();
        assert_eq!(decoded, block);
    }

    #[test]
    fn test_decode_after_30pct_loss() {
        // K = 16, N = 24 → теряем ~30%
        let enc = ErasureEncoder::new(cfg(16, 256, 1.5)).unwrap();
        let block: Vec<u8> = (0..enc.block_size()).map(|i| (i * 7 + 13) as u8).collect();
        let symbols = enc.encode(&block).unwrap();
        let mut rng = StdRng::seed_from_u64(42);
        let survived: Vec<ErasureSymbol> = symbols
            .clone()
            .into_iter()
            .filter(|_| rng.r#gen::<f64>() >= 0.3)
            .collect();
        assert!(survived.len() >= 16, "осталось {}", survived.len());
        let decoded = decode(&survived, 16, 256).unwrap();
        assert_eq!(decoded, block);
    }

    #[test]
    fn test_any_k_of_n() {
        // Гарантия MDS: любые K из N восстанавливают поток.
        let enc = ErasureEncoder::new(cfg(8, 128, 2.0)).unwrap();
        let block = vec![0xAB; enc.block_size()];
        let symbols = enc.encode(&block).unwrap();
        assert_eq!(symbols.len(), 16);
        let odd: Vec<ErasureSymbol> = symbols
            .iter()
            .enumerate()
            .filter(|(i, _)| i % 2 == 1)
            .map(|(_, s)| s.clone())
            .collect();
        assert_eq!(odd.len(), 8);
        let decoded = decode(&odd, 8, 128).unwrap();
        assert_eq!(decoded, block);
    }

    #[test]
    fn test_all_sources_lost_use_repairs() {
        // Чтобы восстановить блок без единого исходного символа,
        // нужно ровно K repair-символов ⇒ N = 2K (redundancy 2.0).
        let enc = ErasureEncoder::new(cfg(8, 256, 2.0)).unwrap();
        let block = vec![0x5A; enc.block_size()];
        let symbols = enc.encode(&block).unwrap();
        let repairs: Vec<ErasureSymbol> = symbols
            .iter()
            .filter(|s| s.index >= 8)
            .take(8)
            .cloned()
            .collect();
        assert_eq!(repairs.len(), 8);
        let decoded = decode(&repairs, 8, 256).unwrap();
        assert_eq!(decoded, block);
    }

    #[test]
    fn test_insufficient_returns_error() {
        let enc = ErasureEncoder::new(cfg(16, 256, 1.2)).unwrap();
        let block = vec![0u8; enc.block_size()];
        let symbols = enc.encode(&block).unwrap();
        let truncated: Vec<ErasureSymbol> = symbols.into_iter().take(15).collect();
        match decode(&truncated, 16, 256) {
            Err(Error::ErasureInsufficient {
                available,
                required,
            }) => {
                assert_eq!(available, 15);
                assert_eq!(required, 16);
            }
            other => panic!("ожидали ErasureInsufficient, получили {other:?}"),
        }
    }

    #[test]
    fn test_fuzz_many_loss_patterns() {
        let enc = ErasureEncoder::new(cfg(24, 512, 1.6)).unwrap();
        let block: Vec<u8> = (0..enc.block_size()).map(|i| (i % 251) as u8).collect();
        let symbols = enc.encode(&block).unwrap();
        let mut rng = StdRng::seed_from_u64(7);
        for round in 0..40 {
            let drop_rate = 0.15 + (round as f64) * 0.003;
            let survived: Vec<ErasureSymbol> = symbols
                .clone()
                .into_iter()
                .filter(|_| rng.r#gen::<f64>() >= drop_rate)
                .collect();
            if survived.len() >= enc.k() {
                let decoded = decode(&survived, enc.k(), enc.symbol_size()).unwrap();
                assert_eq!(decoded, block, "round {round} (loss {drop_rate:.2})");
            }
        }
    }

    #[test]
    fn test_k1() {
        let enc = ErasureEncoder::new(cfg(1, 256, 2.0)).unwrap();
        let block = vec![0x42u8; 256];
        let symbols = enc.encode(&block).unwrap();
        assert_eq!(symbols.len(), 2);
        let decoded = decode(&symbols[1..], 1, 256).unwrap();
        assert_eq!(decoded, block);
    }

    #[test]
    fn test_padding_rejection() {
        let enc = ErasureEncoder::new(cfg(4, 256, 1.5)).unwrap();
        let res = enc.encode(&vec![0u8; 600]); // не кратно символу
        assert!(res.is_err());
    }

    #[test]
    fn test_config_validation() {
        assert!(
            ErasureConfig {
                source_symbols: 0,
                symbol_size: 256,
                redundancy: 1.5
            }
            .validate()
            .is_err()
        );
        assert!(
            ErasureConfig {
                source_symbols: 4,
                symbol_size: 32,
                redundancy: 1.5
            }
            .validate()
            .is_err()
        );
        assert!(
            ErasureConfig {
                source_symbols: 4,
                symbol_size: 256,
                redundancy: 3.0
            }
            .validate()
            .is_err()
        );
        // Валидная конфигурация не должна падать.
        assert!(cfg(4, 256, 1.5).validate().is_ok());
    }

    #[test]
    fn test_adaptive_fec_erasure_integration() {
        use crate::adaptive_fec::AdaptiveFec;
        // Эти строчки — фикстуры для теста, чтобы не тащить лишние зависимости.
        let cfg0 = cfg(4, 256, 1.5);
        let encoder0 = ErasureEncoder::new(cfg0).unwrap();

        // 1. Чистый канал → избыточность ≤ 0.1 → R чуть выше 1.0.
        let mut fec = AdaptiveFec::new();
        for _ in 0..32 {
            fec.observe(true);
        }
        let enc_clean = encoder0.with_redundancy(fec.target_redundancy()).unwrap();
        let gained = enc_clean.n() - encoder0.k();
        assert!(
            gained <= 1,
            "чистый канал не должен требовать заметного FEC"
        );

        // 2. Потери 25% → избыточность заметно выше.
        let mut fec_lossy = AdaptiveFec::new();
        for _ in 0..32 {
            fec_lossy.observe(false);
        }
        let enc_lossy = encoder0
            .with_redundancy(fec_lossy.target_redundancy())
            .unwrap();
        assert!(
            enc_lossy.n() > enc_clean.n(),
            "при росте потерь N должен расти: clean={}, lossy={}",
            enc_clean.n(),
            enc_lossy.n()
        );
    }
}
