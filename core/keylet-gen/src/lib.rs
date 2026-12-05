//! Password and passphrase generation, plus strength estimation (zxcvbn).
//!
//! All randomness comes from the OS CSPRNG (`getrandom`); every choice is uniform via
//! rejection sampling. There is no seeded or thread-local fallback: if the OS cannot
//! provide randomness, generation returns [`GenError::Random`].

#![forbid(unsafe_code)]

use std::sync::OnceLock;

/// Lowercase letters.
pub const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
/// Uppercase letters.
pub const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
/// Decimal digits.
pub const DIGITS: &str = "0123456789";
/// Symbols (matches the Pocket prototype).
pub const SYMBOLS: &str = "!@#$%^&*-_=+?";
/// Characters removed when `avoid_ambiguous` is set.
pub const AMBIGUOUS: &str = "Il1O0o";

/// Raw EFF large wordlist (dice-numbered lines). CC BY 3.0 US, EFF; see `data/README.md`.
pub const EFF_LARGE_RAW: &str = include_str!("../data/eff_large_wordlist.txt");
/// Raw EFF short wordlist 1 (dice-numbered lines). Used later by pairing (CRYPTO 8.2).
pub const EFF_SHORT_1_RAW: &str = include_str!("../data/eff_short_wordlist_1.txt");

/// Number of words in the EFF large list.
pub const EFF_LARGE_LEN: usize = 7776;
/// Number of words in the EFF short list 1.
pub const EFF_SHORT_1_LEN: usize = 1296;

fn parse_words(raw: &'static str) -> Vec<&'static str> {
    raw.lines()
        .filter_map(|l| l.split_whitespace().nth(1))
        .collect()
}

/// The EFF large wordlist (7 776 words, dice numbers stripped).
pub fn eff_large_words() -> &'static [&'static str] {
    static W: OnceLock<Vec<&'static str>> = OnceLock::new();
    W.get_or_init(|| parse_words(EFF_LARGE_RAW))
}

/// The EFF short wordlist 1 (1 296 words, dice numbers stripped).
pub fn eff_short_1_words() -> &'static [&'static str] {
    static W: OnceLock<Vec<&'static str>> = OnceLock::new();
    W.get_or_init(|| parse_words(EFF_SHORT_1_RAW))
}

/// Errors from generation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GenError {
    /// No character set is enabled.
    #[error("enable at least one character set")]
    NoCharacterSet,
    /// Length outside 8..=128.
    #[error("length must be between 8 and 128")]
    BadLength,
    /// Word count outside 3..=20.
    #[error("word count must be between 3 and 20")]
    BadWordCount,
    /// Length is smaller than the number of enabled sets.
    #[error("length is smaller than the number of enabled sets")]
    LengthTooShort,
    /// The OS random source failed.
    #[error("operating system randomness unavailable")]
    Random,
}

/// Uniform integer in `0..n` by rejection sampling over the OS CSPRNG.
fn uniform(n: usize) -> Result<usize, GenError> {
    if n == 0 {
        return Err(GenError::BadLength);
    }
    let n = n as u64;
    let zone = u64::MAX - (u64::MAX % n + 1) % n; // largest value so that zone+1 is a multiple of n
    loop {
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).map_err(|_| GenError::Random)?;
        let v = u64::from_le_bytes(b);
        if v <= zone {
            return Ok((v % n) as usize);
        }
    }
}

/// Options for [`generate_password`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordOptions {
    /// Length, 8..=128 (default 20).
    pub length: usize,
    /// Include a-z.
    pub lowercase: bool,
    /// Include A-Z.
    pub uppercase: bool,
    /// Include 0-9.
    pub digits: bool,
    /// Include [`SYMBOLS`].
    pub symbols: bool,
    /// Drop [`AMBIGUOUS`] characters from every set.
    pub avoid_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: false,
        }
    }
}

impl PasswordOptions {
    fn sets(&self) -> Result<Vec<Vec<char>>, GenError> {
        if !(8..=128).contains(&self.length) {
            return Err(GenError::BadLength);
        }
        let sets: Vec<Vec<char>> = [
            (self.lowercase, LOWERCASE),
            (self.uppercase, UPPERCASE),
            (self.digits, DIGITS),
            (self.symbols, SYMBOLS),
        ]
        .into_iter()
        .filter(|(on, _)| *on)
        .map(|(_, s)| {
            s.chars()
                .filter(|c| !self.avoid_ambiguous || !AMBIGUOUS.contains(*c))
                .collect()
        })
        .collect();
        if sets.is_empty() {
            return Err(GenError::NoCharacterSet);
        }
        if self.length < sets.len() {
            return Err(GenError::LengthTooShort);
        }
        Ok(sets)
    }

    /// Exact entropy in bits for these settings: `length * log2(alphabet size)`.
    pub fn entropy_bits(&self) -> Result<f64, GenError> {
        let n: usize = self.sets()?.iter().map(Vec::len).sum();
        Ok(self.length as f64 * (n as f64).log2())
    }
}

/// A generated value with the entropy of the settings that produced it.
#[derive(Debug, Clone, PartialEq)]
pub struct Generated {
    /// The generated text.
    pub text: String,
    /// Entropy in bits derived from the generator settings.
    pub entropy_bits: f64,
}

/// Generate a random password: at least one character from each enabled set, then shuffled.
pub fn generate_password(opts: &PasswordOptions) -> Result<Generated, GenError> {
    let sets = opts.sets()?;
    let pool: Vec<char> = sets.iter().flatten().copied().collect();
    let mut out: Vec<char> = Vec::with_capacity(opts.length);
    for s in &sets {
        out.push(s[uniform(s.len())?]);
    }
    while out.len() < opts.length {
        out.push(pool[uniform(pool.len())?]);
    }
    for i in (1..out.len()).rev() {
        out.swap(i, uniform(i + 1)?);
    }
    Ok(Generated {
        text: out.into_iter().collect(),
        entropy_bits: opts.length as f64 * (pool.len() as f64).log2(),
    })
}

/// Options for [`generate_passphrase`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseOptions {
    /// Number of words, 3..=20 (default 5).
    pub words: usize,
    /// Separator between words (default "-").
    pub separator: String,
    /// Capitalise each word.
    pub capitalize: bool,
    /// Append a random two-digit number (10..=99) as a final element.
    pub include_number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            words: 5,
            separator: "-".into(),
            capitalize: false,
            include_number: false,
        }
    }
}

impl PassphraseOptions {
    /// Exact entropy in bits: `words * log2(7776)`, plus `log2(90)` with a number.
    pub fn entropy_bits(&self) -> Result<f64, GenError> {
        if !(3..=20).contains(&self.words) {
            return Err(GenError::BadWordCount);
        }
        let mut bits = self.words as f64 * (EFF_LARGE_LEN as f64).log2();
        if self.include_number {
            bits += 90f64.log2();
        }
        Ok(bits)
    }
}

/// Generate a passphrase from the EFF large wordlist.
pub fn generate_passphrase(opts: &PassphraseOptions) -> Result<Generated, GenError> {
    let entropy_bits = opts.entropy_bits()?;
    let list = eff_large_words();
    let mut parts: Vec<String> = Vec::with_capacity(opts.words + 1);
    for _ in 0..opts.words {
        let w = list[uniform(list.len())?];
        parts.push(if opts.capitalize {
            let mut c = w.chars();
            c.next()
                .map(|f| f.to_uppercase().chain(c).collect())
                .unwrap_or_default()
        } else {
            w.to_string()
        });
    }
    if opts.include_number {
        parts.push((10 + uniform(90)?).to_string());
    }
    Ok(Generated {
        text: parts.join(&opts.separator),
        entropy_bits,
    })
}

/// Entropy-based rating for generated values, with the Pocket prototype's thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntropyRating {
    /// Level 1..=5 (the meter's five bars).
    pub level: u8,
    /// Short label, e.g. "Strong".
    pub label: &'static str,
}

/// Rate generator entropy: <36 weak, <60 okay, <80 strong, <128 very strong, else unbreakable.
pub fn rate_entropy(bits: f64) -> EntropyRating {
    let (level, label) = if bits < 36.0 {
        (1, "Weak")
    } else if bits < 60.0 {
        (2, "Okay")
    } else if bits < 80.0 {
        (3, "Strong")
    } else if bits < 128.0 {
        (4, "Very strong")
    } else {
        (5, "Practically unbreakable")
    };
    EntropyRating { level, label }
}

/// zxcvbn-based strength for user-typed values.
#[derive(Debug, Clone, PartialEq)]
pub struct Strength {
    /// zxcvbn score 0..=4.
    pub score: u8,
    /// log10 of the estimated guesses.
    pub guesses_log10: f64,
    /// Short crack-time label (offline, slow hashing), e.g. "3 years".
    pub crack_time: String,
}

/// Estimate the strength of a typed password with zxcvbn.
pub fn estimate_strength(password: &str) -> Strength {
    let e = zxcvbn::zxcvbn(password, &[]);
    Strength {
        score: u8::from(e.score()),
        guesses_log10: e.guesses_log10(),
        crack_time: e
            .crack_times()
            .offline_slow_hashing_1e4_per_second()
            .to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn wordlists_load() {
        assert_eq!(eff_large_words().len(), EFF_LARGE_LEN);
        assert_eq!(eff_short_1_words().len(), EFF_SHORT_1_LEN);
        assert_eq!(eff_large_words()[0], "abacus");
        assert!(
            eff_large_words()
                .iter()
                .all(|w| w.chars().all(|c| c.is_ascii_lowercase() || c == '-'))
        );
    }

    #[test]
    fn password_charset_and_length() {
        for i in 0..2000 {
            let o = PasswordOptions {
                length: 8 + i % 121,
                lowercase: i % 2 == 0 || i % 3 == 0,
                uppercase: i % 3 != 0,
                digits: i % 5 != 0,
                symbols: i % 7 != 0,
                avoid_ambiguous: i % 4 == 0,
            };
            let Ok(g) = generate_password(&o) else {
                continue;
            };
            assert_eq!(g.text.chars().count(), o.length);
            let has = |s: &str| g.text.chars().any(|c| s.contains(c));
            assert_eq!(o.lowercase, has(LOWERCASE), "{o:?} {}", g.text);
            assert_eq!(o.uppercase, has(UPPERCASE));
            assert_eq!(o.digits, has(DIGITS));
            assert_eq!(o.symbols, has(SYMBOLS));
            if o.avoid_ambiguous {
                assert!(!g.text.chars().any(|c| AMBIGUOUS.contains(c)));
            }
        }
    }

    #[test]
    fn password_errors() {
        let off = PasswordOptions {
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
            ..Default::default()
        };
        assert_eq!(generate_password(&off), Err(GenError::NoCharacterSet));
        let bad = PasswordOptions {
            length: 7,
            ..Default::default()
        };
        assert_eq!(generate_password(&bad), Err(GenError::BadLength));
        let bad = PasswordOptions {
            length: 129,
            ..Default::default()
        };
        assert_eq!(generate_password(&bad), Err(GenError::BadLength));
    }

    #[test]
    fn uniform_chi_square() {
        let o = PasswordOptions {
            length: 100,
            uppercase: false,
            digits: false,
            symbols: false,
            ..Default::default()
        };
        let mut counts: HashMap<char, f64> = HashMap::new();
        let mut total = 0.0;
        // The forced first-per-set char is also uniform here (single set), so all 200 000 count.
        for _ in 0..2000 {
            for c in generate_password(&o).unwrap().text.chars() {
                *counts.entry(c).or_default() += 1.0;
                total += 1.0;
            }
        }
        assert_eq!(counts.len(), 26);
        let exp = total / 26.0;
        let chi: f64 = counts.values().map(|c| (c - exp).powi(2) / exp).sum();
        // df = 25; 70 is far above the 99.999th percentile (~58), so false failures are ~1e-6.
        assert!(chi < 70.0, "chi-square {chi}");
    }

    #[test]
    fn uniform_in_range() {
        for n in [1usize, 2, 3, 26, 90, 7776, 1 << 20] {
            for _ in 0..200 {
                assert!(uniform(n).unwrap() < n);
            }
        }
    }

    #[test]
    fn passphrase_shape() {
        let o = PassphraseOptions {
            words: 6,
            separator: " ".into(),
            capitalize: true,
            include_number: true,
        };
        let g = generate_passphrase(&o).unwrap();
        let parts: Vec<&str> = g.text.split(' ').collect();
        assert_eq!(parts.len(), 7);
        for w in &parts[..6] {
            assert!(w.chars().next().unwrap().is_uppercase());
            assert!(eff_large_words().contains(&w.to_lowercase().as_str()));
        }
        let n: u32 = parts[6].parse().unwrap();
        assert!((10..=99).contains(&n));
        let g = generate_passphrase(&PassphraseOptions::default()).unwrap();
        // Four EFF words contain a hyphen (drop-down, felt-tip, t-shirt, yo-yo), so a default
        // passphrase can split into more than five parts.
        assert!(g.text.split('-').count() >= 5);
        assert_eq!(g.text, g.text.to_lowercase());
        assert!(
            generate_passphrase(&PassphraseOptions {
                words: 2,
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            generate_passphrase(&PassphraseOptions {
                words: 21,
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn entropy_math() {
        let g = generate_password(&PasswordOptions {
            length: 10,
            uppercase: false,
            digits: false,
            symbols: false,
            ..Default::default()
        })
        .unwrap();
        assert!((g.entropy_bits - 10.0 * 26f64.log2()).abs() < 1e-9);
        let all = PasswordOptions::default();
        assert!((all.entropy_bits().unwrap() - 20.0 * 75f64.log2()).abs() < 1e-9); // 26+26+10+13
        let amb = PasswordOptions {
            avoid_ambiguous: true,
            ..all
        };
        // drops I l O o (4 letters) and 1 0 (2 digits) = 6 chars
        assert!((amb.entropy_bits().unwrap() - 20.0 * 69f64.log2()).abs() < 1e-9);
        let p = PassphraseOptions {
            words: 5,
            include_number: true,
            ..Default::default()
        };
        let want = 5.0 * 7776f64.log2() + 90f64.log2();
        assert!((generate_passphrase(&p).unwrap().entropy_bits - want).abs() < 1e-9);
        assert!((5.0 * 7776f64.log2() - 64.62).abs() < 0.01);
    }

    #[test]
    fn rating_thresholds() {
        assert_eq!(rate_entropy(10.0).level, 1);
        assert_eq!(rate_entropy(40.0).level, 2);
        assert_eq!(rate_entropy(70.0).level, 3);
        assert_eq!(rate_entropy(100.0).level, 4);
        assert_eq!(rate_entropy(130.0).level, 5);
    }

    #[test]
    fn zxcvbn_scores() {
        assert_eq!(estimate_strength("password").score, 0);
        let g = generate_passphrase(&PassphraseOptions {
            words: 6,
            ..Default::default()
        })
        .unwrap();
        let s = estimate_strength(&g.text);
        assert_eq!(s.score, 4, "{}", g.text);
        assert!(s.guesses_log10 > 10.0);
        assert!(!s.crack_time.is_empty());
    }
}
