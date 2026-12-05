//! Replays the committed corpus through the oracles, without libFuzzer.
//!
//! Two jobs. Regression: every seed under `seeds/`, and every input a campaign promoted into
//! `corpus/`, runs through the matching oracle on a plain `cargo test`, so a reproducer keeps
//! being checked long after whoever found it moved on.
//!
//! And validating the oracles themselves: an oracle that models the crate wrongly reports
//! findings that are not bugs, and the way to find out is to run it over inputs built to hit its
//! edges. [`generated`] does that from a fixed seed, so a failure reproduces from the test name
//! and the iteration it prints.

use std::path::{Path, PathBuf};

use tessera_fuzz::oracle;

type Oracle = fn(&str);

fn dir(kind: &str, target: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(kind)
        .join(target)
}

/// Runs every file in `dir` through `oracle`. A missing directory replays nothing: `corpus/`
/// holds only a `.gitkeep` in a fresh clone.
fn replay(dir: &Path, oracle: Oracle) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut replayed = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() || path.file_name().is_some_and(|n| n == ".gitkeep") {
            continue;
        }
        // The targets take `&str`, so libFuzzer only ever hands them UTF-8; a file that is not
        // is not their input.
        let Ok(data) = std::fs::read_to_string(&path) else {
            continue;
        };
        let outcome = std::panic::catch_unwind(|| oracle(&data));
        assert!(outcome.is_ok(), "{} failed", path.display());
        replayed += 1;
    }
    replayed
}

fn replay_target(target: &str, oracle: Oracle) {
    let seeds = replay(&dir("seeds", target), oracle);
    assert!(
        seeds > 0,
        "no seeds for `{target}`: the corpus is what makes this test mean anything"
    );
    replay(&dir("corpus", target), oracle);
}

macro_rules! seeds {
    ($($target:ident),* $(,)?) => {
        mod seeds {
            $(
                #[test]
                fn $target() {
                    super::replay_target(stringify!($target), super::oracle::$target::check);
                }
            )*
        }
    };
}

seeds!(
    access_token,
    credentials,
    dpop_proof,
    hint,
    http_date,
    revocation_cache,
    session_lifecycle,
);

/// A deterministic input generator standing in for a mutation engine. It has no coverage
/// feedback, so it explores by combination rather than discovery; what it is good at is hitting
/// every pairing of the tokens that sit on a rule boundary quickly, which is where an oracle that
/// models the crate wrongly gives itself away.
mod generated {
    use super::{Oracle, oracle};

    /// xorshift64*, so the sequence is fixed across platforms and runs.
    pub(super) struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n.max(1)
        }

        fn chance(&mut self, one_in: u64) -> bool {
            self.below(one_in) == 0
        }

        fn pick<'a, T>(&mut self, options: &'a [T]) -> &'a T {
            &options[usize::try_from(self.below(options.len() as u64)).expect("fits")]
        }
    }

    const DEFAULT_ITERATIONS: usize = 500;

    /// `TESSERA_FUZZ_ITERATIONS` raises the budget without a recompile; CI raises it.
    fn iterations() -> usize {
        std::env::var("TESSERA_FUZZ_ITERATIONS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(DEFAULT_ITERATIONS)
    }

    /// Runs `oracle` over generated inputs, naming the one that fails.
    fn sweep(seed: u64, oracle: Oracle, generate: fn(&mut Rng) -> String) {
        let mut rng = Rng(seed);
        for iteration in 0..iterations() {
            let input = generate(&mut rng);
            let outcome = std::panic::catch_unwind(|| oracle(&input));
            assert!(
                outcome.is_ok(),
                "seed {seed:#x}, iteration {iteration} failed on input:\n{input}"
            );
        }
    }

    fn lines(rng: &mut Rng, max: u64, line: fn(&mut Rng) -> String) -> String {
        (0..=rng.below(max))
            .map(|_| line(rng))
            .collect::<Vec<_>>()
            .join("\n")
    }

    const JSON_VALUES: &[&str] = &[
        "null",
        "true",
        "0",
        "1",
        "2",
        "3",
        "4",
        "-1",
        "255",
        "256",
        "65535",
        "65536",
        "1.0",
        "1e3",
        "\"\"",
        "\"x\"",
        "[]",
        "{}",
        "[\"tessera-fuzz\"]",
        "[\"other\",\"tessera-fuzz\"]",
        "[1]",
        "9223372036854775807",
        "-9223372036854775808",
        "18446744073709551615",
        "1800000000",
        "1800001800",
        "1799999999",
        "\"1800000000\"",
    ];

    fn dpop_proof(rng: &mut Rng) -> String {
        const HEADER: &[&str] = &[
            "typ", "alg", "jwk", "kid", "cty", "jku", "x5c", "b64", "crit",
        ];
        const HEADER_VALUES: &[&str] = &[
            "dpop+jwt",
            "DPOP+JWT",
            "jwt",
            "ES256",
            "ES384",
            "RS256",
            "none",
            "HS256",
            "EdDSA",
            "{\"kty\":\"EC\"}",
            "5",
            "null",
            "[\"b64\"]",
            "false",
        ];
        const JWK: &[&str] = &[
            "kty", "crv", "x", "y", "d", "use", "alg", "kid", "key_ops", "ext",
        ];
        const JWK_VALUES: &[&str] = &[
            "EC",
            "OKP",
            "P-256",
            "P-384",
            "Ed25519",
            // The Ed25519 identity point: canonical, valid, and of small order.
            "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "sig",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "QPAkMX_U7VNDDV7ipqRTG2GughezQa2LMeBmNH5jggA",
            "QPAkMX_U7VNDDV7ipqRTG2GughezQa2LMeBmNH5jggA=",
            "QPAkMX/U7VNDDV7ipqRTG2GughezQa2LMeBmNH5jggA",
            "QPAkMX_U7VNDDV7ipqRTG2GughezQa2LMeBmNH5jggB",
            "x",
            "",
            "[\"sign\"]",
            "1",
            "true",
        ];
        const CLAIMS: &[&str] = &[
            "jti", "htm", "htu", "iat", "ath", "nonce", "exp", "nbf", "aud", "iss", "sub", "extra",
        ];
        const CLAIM_VALUES: &[&str] = &[
            "GET",
            "get",
            "POST",
            "https://reader.example/v1/me",
            "HTTPS://READER.EXAMPLE/v1/me",
            "https://reader.example:443/v1/me",
            "https://reader.example/v1/me?x=1#f",
            "https://reader.example/v1/ME",
            "https://reader.example:8443/v1/me",
            "http://reader.example/v1/me",
            "https://u:p@reader.example/v1/me",
            "/v1/me",
            "https://reader.example/api/v1/me",
            "https://reader.example/v1/me/",
            "",
        ];
        const METHODS: &[&str] = &["GET", "POST", "DELETE", "get", "HEAD", ""];
        const PATHS: &[&str] = &["/v1/me", "/v1/ME", "/", "", "/v1/me/", "/v1/%6De", "/a b"];
        const ORIGINS: &[&str] = &[
            "https://reader.example",
            "https://reader.example/",
            "https://reader.example/api",
            "https://READER.example:443",
            "http://reader.example",
            "https://reader.example:8443",
        ];
        const NONCES: &[&str] = &[
            "fresh", "prev", "stale", "next", "foreign", "none", "", "AAAA",
        ];
        const CLOCKS: &[&str] = &[
            "0", "1", "119", "120", "121", "239", "240", "300", "301", "-300", "-301", "-120",
            "100000",
        ];
        lines(rng, 6, |rng| match rng.below(16) {
            0 => format!("k:={}", rng.below(3)),
            1 => format!("j:={}", rng.below(3)),
            2 => format!("m:={}", rng.pick(METHODS)),
            3 => format!("p:={}", rng.pick(PATHS)),
            4 => format!("o:={}", rng.pick(ORIGINS)),
            5 => format!("t:={}", rng.pick(&["tok", "token-value", "", "a.b.c"])),
            6 => format!("b:={}", rng.pick(&["0", "1", "2", "x", ""])),
            7 => format!("s:={}", rng.pick(CLOCKS)),
            8 => format!("n:={}", rng.pick(NONCES)),
            9 => format!("h:{}={}", rng.pick(HEADER), rng.pick(HEADER_VALUES)),
            10 => format!("H:{}=", rng.pick(HEADER)),
            11 => format!("w:{}={}", rng.pick(JWK), rng.pick(JWK_VALUES)),
            12 => format!("W:{}=", rng.pick(JWK)),
            13 if rng.chance(2) => format!("c:{}={}", rng.pick(CLAIMS), rng.pick(CLAIM_VALUES)),
            13 => format!("c:{}={}", rng.pick(CLAIMS), rng.pick(JSON_VALUES)),
            14 => format!("C:{}=", rng.pick(CLAIMS)),
            _ => format!("x:={}", rng.pick(&["sig", "dot", "none"])),
        })
    }

    fn access_token(rng: &mut Rng) -> String {
        const HEADER: &[&str] = &["typ", "alg", "kid", "cty", "jwk", "crit"];
        const HEADER_VALUES: &[&str] = &[
            "at+jwt",
            "AT+JWT",
            "jwt",
            "application/at+jwt",
            "EdDSA",
            "ES256",
            "HS256",
            "none",
            "other-kid",
            "",
        ];
        const CLAIMS: &[&str] = &[
            "ver", "hv", "iss", "aud", "sub", "sid", "uep", "cnf", "iat", "exp", "jti", "name",
            "nbf",
        ];
        const STRINGS: &[&str] = &[
            "https://reader.example",
            "https://reader.example/",
            "tessera-fuzz",
            "other",
            "0192f0c4-3b1e-7d2a-9f00-1234567890ab",
            "0192f0c43b1e7d2a9f001234567890ab",
            "{0192f0c4-3b1e-7d2a-9f00-1234567890ab}",
            "urn:uuid:0192f0c4-3b1e-7d2a-9f00-1234567890ab",
            "not-a-uuid",
            "{\"jkt\":\"abc\"}",
            "{\"jkt\":1}",
            "{\"jkt\":\"abc\",\"x\":1}",
        ];
        lines(rng, 5, |rng| match rng.below(10) {
            0 => format!("k:={}", rng.below(2)),
            1 => format!("h:{}={}", rng.pick(HEADER), rng.pick(HEADER_VALUES)),
            2 => format!("H:{}=", rng.pick(HEADER)),
            3 => format!("c:{}={}", rng.pick(CLAIMS), rng.pick(JSON_VALUES)),
            4 => format!("c:{}={}", rng.pick(CLAIMS), rng.pick(STRINGS)),
            5 => format!("C:{}=", rng.pick(CLAIMS)),
            6 => format!("l:={}", rng.pick(&["0", "30", "86400"])),
            7 => format!(
                "s:={}",
                rng.pick(&["0", "1799", "1800", "1829", "1830", "-5", "100000000"])
            ),
            8 if rng.chance(3) => format!(
                "M:{}={}\nT:={}\nJ:={}\nN:={}",
                rng.pick(&["reader-1", "", "x y", "\u{e9}"]),
                rng.pick(&["0", "1", "-1", "9223372036854775807"]),
                rng.pick(&["1", "1800", "100000000"]),
                rng.pick(&["jkt", ""]),
                rng.pick(&["Reader", "", "\u{0}"]),
            ),
            _ => format!("x:={}", rng.pick(&["sig", "none"])),
        })
    }

    fn session_lifecycle(rng: &mut Rng) -> String {
        const WAITS: &[&str] = &[
            "0", "1", "59", "60", "61", "1800", "86400", "2500000", "2500000", "2591999",
            "2592000", "2592001", "7775999", "7776000", "7776001",
        ];
        let mut out = vec![format!(
            "start:{}={}",
            rng.below(4),
            rng.pick(&["none", "0", "1"])
        )];
        for _ in 0..rng.below(24) {
            out.push(match rng.below(16) {
                0 | 1 => format!("start:{}={}", rng.below(4), rng.pick(&["none", "0", "1"])),
                2..=6 => format!(
                    "refresh:{}={}",
                    rng.below(8),
                    rng.pick(&["none", "0", "1", "0", "1"])
                ),
                7 => format!("logout:{}=", rng.below(8)),
                8 => format!("endall:{}=", rng.below(4)),
                9 => "forge:=".to_owned(),
                10 if rng.chance(8) => "refuse:=".to_owned(),
                11 => format!("rekey:={}", rng.pick(&["plain", "0", "1", "x"])),
                12 if rng.chance(2) => "unkey:=".to_owned(),
                _ => format!("wait:={}", rng.pick(WAITS)),
            });
        }
        out.join("\n")
    }

    fn revocation_cache(rng: &mut Rng) -> String {
        let mut out = Vec::new();
        if rng.chance(4) {
            out.push(format!("cap:={}", rng.below(6)));
        }
        for _ in 0..=rng.below(30) {
            out.push(match rng.below(12) {
                0 | 1 => format!("e:{}=", rng.pick(&["a", "b", ""])),
                2 => format!("g:{}=", rng.pick(&["a", "b"])),
                3 => format!("x:{}=", rng.below(3)),
                4 | 5 => format!("d:={}", rng.below(16)),
                6 => "l:=".to_owned(),
                7 => "D:=".to_owned(),
                8 => "s:=".to_owned(),
                9 => format!(
                    "w:={}",
                    rng.pick(&["1", "60", "1859", "1860", "1861", "3600"])
                ),
                _ => format!(
                    "q:{}={},{}",
                    rng.pick(&["a", "b", ""]),
                    rng.below(3),
                    rng.below(5)
                ),
            });
        }
        out.join("\n")
    }

    fn credentials(rng: &mut Rng) -> String {
        const VALUES: &[&str] = &[
            "Bearer tok",
            "bearer tok",
            "BEARER tok",
            "DPoP tok",
            "dpop tok",
            "Basic dXNlcg==",
            "Bearer",
            "Bearer ",
            "Bearer  tok",
            "Bearer tok ",
            "Bearer\ttok",
            "Bearer tok\\t",
            "Bearer a b",
            "Bearer \\x80",
            "Bearer t\\xffok",
            "DPoP",
            " Bearer tok",
            "Bearer\\t tok",
            "eyJ.proof.sig",
            "",
            "Bearer abcdefghijklmnop",
        ];
        lines(rng, 4, |rng| match rng.below(5) {
            0 | 1 => format!("a:={}", rng.pick(VALUES)),
            2 | 3 => format!("d:={}", rng.pick(VALUES)),
            _ => format!(
                "o:{}={}",
                rng.pick(&["Authorization", "DPOP", "x-other"]),
                rng.pick(VALUES)
            ),
        })
    }

    fn hint(rng: &mut Rng) -> String {
        const RAW: &[&str] = &[
            r#"{"k":"epoch","s":"u","e":3,"t":1800000000.25}"#,
            r#"{"k":"epoch","s":"u","e":3.5,"t":1}"#,
            r#"{"k":"epoch","s":"u","e":9223372036854775807,"t":-1}"#,
            r#"{"k":"gone","s":"","t":1e300}"#,
            r#"{"k":"gone","s":"u","t":-1e11}"#,
            r#"{"k":"session","id":"0192f0c4-3b1e-7d2a-9f00-1234567890ab","t":0}"#,
            r#"{"k":"session","id":"0192f0c43b1e7d2a9f001234567890ab","t":0.000000001}"#,
            r#"{"k":"hb"}"#,
            r#"{"k":"epoch","s":"u","e":1,"t":"1"}"#,
            r#"{"t":1,"k":"gone","s":"\ud800"}"#,
            "[]",
            "",
        ];
        lines(rng, 4, |rng| {
            let time = format!(
                "{},{}",
                rng.pick(&[
                    "0",
                    "1800000000",
                    "-1",
                    "95000000000",
                    "-95000000000",
                    "4102444800"
                ]),
                rng.pick(&["0", "1", "999999999", "500000000", "123456789"])
            );
            match rng.below(4) {
                0 => format!("r:={}", rng.pick(RAW)),
                1 => format!(
                    "e:{}={},{time}",
                    rng.pick(&["u", "", "\"q\"", "\\x00"]),
                    rng.pick(&["0", "-1", "9223372036854775807"])
                ),
                2 => format!("g:{}={time}", rng.pick(&["u", "\\u2028"])),
                _ => format!("x:{}={time}", rng.below(1_000)),
            }
        })
    }

    fn http_date(rng: &mut Rng) -> String {
        const DATES: &[&str] = &[
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:60 GMT",
            "Sun, 06 Nov 1994 08:49:61 GMT",
            "Mon, 29 Feb 2000 00:00:00 GMT",
            "Mon, 29 Feb 1900 00:00:00 GMT",
            "Mon, 29 Feb 2024 23:59:59 GMT",
            "Fri, 31 Apr 2026 00:00:00 GMT",
            "Sun, 00 Nov 1994 08:49:37 GMT",
            "Sun, 06 nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 94 08:49:37 GMT",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            "Sun, 06 Nov 1994 08:49:37 UTC",
            "Sun, 06 Nov 1994 8:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 GMT ",
            " Sun, 06 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov +994 08:49:37 GMT",
            "Sun, 06 Nov 0000 00:00:00 GMT",
            "Sun, 06 Nov 9999 23:59:59 GMT",
            "x, y, 06 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 24:00:00 GMT",
            "Sun, 06 Nov 1994 08:49:37 GMT x",
            ", 06 Nov 1994 08:49:37 GMT",
            "Sun,  06 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37\u{a0}GMT",
            "Sun, \u{661}\u{662} Nov 1994 08:49:37 GMT",
        ];
        if rng.chance(3) {
            let ts = i64::try_from(rng.below(300_000_000_000)).expect("fits") - 40_000_000_000;
            format!("@{ts}")
        } else {
            (*rng.pick(DATES)).to_owned()
        }
    }

    macro_rules! sweeps {
        ($($target:ident = $seed:expr),* $(,)?) => {
            mod sweep {
                $(
                    #[test]
                    fn $target() {
                        super::sweep($seed, super::oracle::$target::check, super::$target);
                    }
                )*
            }
        };
    }

    sweeps!(
        access_token = 0x5EED_0001,
        credentials = 0x5EED_0002,
        dpop_proof = 0x5EED_0003,
        hint = 0x5EED_0004,
        http_date = 0x5EED_0005,
        revocation_cache = 0x5EED_0006,
        session_lifecycle = 0x5EED_0007,
    );
}
