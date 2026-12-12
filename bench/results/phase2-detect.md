# Phase 2: detector throughput

- Date: 2026-12-11
- Machine: AMD Ryzen 7 7840HS w/ Radeon 780M Graphics, 8 cores / 16 threads, 15.3 GB RAM, Microsoft Windows 11 Home Single Language
- Toolchain: rustc 1.100.1 (MSVC), release profile, regex 1.13.2
- Command: `cargo bench --bench detect --features synthetic` (criterion, 20 samples, one thread)
- Input: 1 MiB of synthetic text per case (`src/detect/synthetic.rs`, fixed seeds)

## Summary

| Case | Time per MiB | MiB/s | MB/s |
|---|---:|---:|---:|
| `prose_with_pii`: prose with one PII value every 20 words | 13.1 ms | 76.3 | 80.0 |
| `prose_without_pii`: prose with no PII (the common case) | 5.6 ms | 179.5 | 188.2 |
| `adversarial`: short digit groups separated by single spaces, plus spaced 12-digit numbers that fail Verhoeff | 163 ms | 6.1 | 6.4 |
| `detect_and_redact`: `prose_with_pii` plus building the redacted copy | 13.1 ms | 76.3 | 80.0 |

Values up to 8 KiB (`BLOCKING_SCAN_BYTES`) are scanned on the session's task. At these
rates that takes about 0.1 ms for prose and about 1.3 ms in the adversarial worst case.
Larger values go to tokio's blocking pool. (The threshold was 64 KiB at first, which meant
up to about 10 ms on a runtime thread for crafted input.) A maximum-size request
(`max_frame_bytes`, 1 MiB by default) costs at most about 165 ms of CPU on one blocking
thread.

## The adversarial case before and after

The first run measured **2.3 s per MiB (0.43 MiB/s)** for the adversarial input. Normal text
was already at the speeds above. The cost grew linearly with input size (128 KiB → 0.28 s,
1 MiB → 2.3 s), so it was a large constant factor, not quadratic behaviour. Timing each
pattern on its own showed that the card pattern took about 1 s of it, roughly 6 µs per
regex search. Two changes fixed it without changing any finding:

1. **Skip to the next viable start after a rejection.** Resuming at `start + 1` inside a run
   of digits restarts the search at every digit, and each restart is then rejected by the
   leading-boundary check. Jumping to the first position after a non-alphanumeric
   character gives the same findings. 2.3 s → 1.1 s per MiB.
2. **Anchored search for cards.** `[2-68](?:[ -]?[0-9]){12,18}`, searched unanchored, makes
   the lazy DFA track a match attempt from every start in a ~37-byte window. On
   digit-dense text that state set explodes, the DFA cache keeps filling, and the regex
   crate falls back to its slower NFA engine. The card pattern now searches only for its
   first digit (`[2-68]`) and matches the full pattern anchored there. 1.1 s → 0.16 s
   per MiB.

`find_all_matches_the_reference_on_generated_text` (in `src/detect/mod.rs`) checks that
every pattern still gives exactly the findings of the straightforward version (unanchored
search, resume at `start + 1`). It runs on generated prose, adversarial input and text with
non-ASCII characters glued to numbers.

## Notes

- Single runs on a laptop vary by a few percent; compare trends, not digits.
- The benchmark is not run in CI. CI compiles it through `cargo clippy --all-targets --all-features`.
