//! Invariants of [`lenient_syntax_warning`] over generated input.

use pano_query::selector::{lenient_syntax_warning, parse_selector, parse_selector_lenient};

/// Small deterministic generator (xorshift), so a failure reproduces.
struct Rng(u64);

impl Rng {
    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        items[(self.0 % items.len() as u64) as usize]
    }
}

const PARTS: &[&str] = &[
    "foo", "Bar", "a_b", "é", "中", "(", ")", "\"", "'", "~>", "~>2", "->", "<-", "->2", "<-1", "&",
    "|", "~", " - ", "kind:", "file:", "banana", "foo:bar", "::", "/", ".", "?", "test:", "\\",
    "how", " ", " ", " ", "1", ":", ",",
];

#[test]
fn warnings_only_follow_a_strict_parse_failure_and_never_panic() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut warned = 0;
    for _ in 0..50_000 {
        let len = rng.pick(&["1", "2", "3", "5", "8", "12"]).parse::<usize>().unwrap();
        let input: String = (0..len).map(|_| rng.pick(PARTS)).collect();
        let warning = lenient_syntax_warning(&input);
        if let Some(err) = &warning {
            warned += 1;
            assert!(parse_selector(input.trim()).is_err(), "warned on valid {input:?}");
            assert!(!input.trim().ends_with('?'), "warned on a question {input:?}");
            let _ = err.format_rustc();
        }
        // The lenient parser still accepts everything that is not blank.
        assert_eq!(parse_selector_lenient(&input).is_err(), input.trim().is_empty(), "{input:?}");
    }
    assert!(warned > 1_000, "the generator must reach the warning path, got {warned}");
}
