# passyard

An offline password strength estimator with a clean single-page UI. Type or paste a
password and get a score (0–4), estimated entropy bits, an offline crack-time model,
and concrete feedback — computed entirely in your browser.

## Run the site

Open `index.html` in a browser, or serve the folder:

```bash
python3 -m http.server 8080   # or: npx serve .
```

## Run the tests

```bash
npm install
npm test
```

## How scoring works

1. **Baseline**: entropy from the character pool actually used
   (lower 26, upper 26, digits 10, symbols 33) × length.
2. **Heuristic penalties** for what real crackers try first:
   - exact matches from a built-in common-password list (hard cap near zero)
   - dictionary words even with leetspeak substitutions (`P@ssw0rd` — crackers
     normalize substitutions, so `@`→`a` doesn't buy you anything)
   - character sequences (`abcd`, `4321`) and keyboard walks (`qwerty`, `asdf`)
   - repeats (`aaa`, `abcabc`), year suffixes (`dragon2024`), date tails
   - short length (< 8) and single character class
3. **Output**: score 0–4, entropy bits, and crack time at a fixed documented
   budget of 10¹⁰ guesses/sec — a model, not a promise.

## Security & privacy notes

- **Fully offline**: no fetches, no analytics, no storage. The password never
  leaves the tab and is never persisted.
- **No dependencies**: nothing in the supply chain to audit beyond two files of
  plain JavaScript.
- The UI is advisory only — it never claims a password is "unhackable"; long,
  high-entropy passwords are the only class it praises.

## Design notes

- `src/core.js` is a pure ES module (no DOM), so the exact estimator shown in the
  UI is what the 13 Node test cases verify, including strict ordering
  (common < mixed-medium < long random) and output-shape invariants.

## License

MIT
