import { test } from "node:test";
import assert from "node:assert/strict";
import { estimate } from "../src/core.js";

const bits = (pw) => estimate(pw).entropyBits;

test("empty input is handled explicitly", () => {
  const r = estimate("");
  assert.equal(r.score, 0);
  assert.equal(r.verdict, "empty");
  assert.equal(r.entropyBits, 0);
});

test("common passwords are capped hard", () => {
  const r = estimate("password");
  assert.ok(r.entropyBits < 20, "bits=" + r.entropyBits);
  assert.ok(r.feedback.some((f) => /common password/i.test(f)));
  assert.equal(r.score, 0);
});

test("common password with substitutions still detected", () => {
  for (const pw of ["P@ssw0rd", "passw0rd", "l3tmein", "qwerty123"]) {
    const r = estimate(pw);
    assert.ok(r.score <= 1, pw + " -> score " + r.score + ", bits " + r.entropyBits);
  }
});

test("sequences and keyboard walks are penalized", () => {
  assert.ok(bits("abcdefgh") < bits("abzq7k!e"));
  const r = estimate("hunter2qwerty");
  assert.ok(r.feedback.some((f) => /keyboard/i.test(f)), JSON.stringify(r.feedback));
});

test("repeats are penalized", () => {
  const r = estimate("aaaaAAAA1111!");
  assert.ok(r.feedback.some((f) => /repeat/i.test(f)));
  const r2 = estimate("abcabcabcabc!");
  assert.ok(r2.feedback.some((f) => /half repeats|repeat/i.test(f)));
});

test("year tail and date tail are penalized", () => {
  assert.ok(bits("dragon2024") < bits("dragon7kx2"));
  const r = estimate("flower15.06.1999");
  assert.ok(r.feedback.some((f) => /date/i.test(f)));
});

test("short passwords are penalized", () => {
  assert.ok(bits("aB3!") < bits("aB3!x9Kq2mZw"));
  const r = estimate("aB3!");
  assert.ok(r.feedback.some((f) => /at least 12/i.test(f)));
});

test("single class penalty", () => {
  assert.ok(bits("onlylowercasepw") < bits("OnlyLower7!x"));
  const r = estimate("onlylowercasepw");
  assert.ok(r.feedback.some((f) => /character class/i.test(f)));
});

test("long mixed passwords score high", () => {
  const r = estimate("correct horse battery staple 42");
  assert.ok(r.score >= 3, "score " + r.score + ", bits " + r.entropyBits);
  const r2 = estimate("9t$Kq2mZw#pL5vXr");
  assert.ok(r2.score >= 3, "score " + r2.score);
});

test("strictly ordered: common < mixed-medium < long random", () => {
  const low = estimate("password").entropyBits;
  const mid = estimate("Blue7river").entropyBits;
  const high = estimate("9t$Kq2mZw#pL5vXr").entropyBits;
  assert.ok(low < mid, low + " < " + mid);
  assert.ok(mid < high, mid + " < " + high);
});

test("output shape and invariants", () => {
  for (const pw of ["", "x", "Password1!", "9t$Kq2mZw#pL5vXr", "aaaa", "2024", "aaaaaaaaaaaaaaaa"]) {
    const r = estimate(pw);
    assert.ok(Number.isFinite(r.entropyBits) && r.entropyBits >= 0, pw);
    assert.ok(r.score >= 0 && r.score <= 4, pw);
    assert.ok(Array.isArray(r.feedback) && r.feedback.length > 0, pw);
    assert.equal(r.guessesPerSecond, 1e10);
    assert.match(r.verdict, /^(empty|very weak|weak|fair|strong|excellent)$/);
  }
});

test("crack time formatting", () => {
  assert.equal(estimate("password").crackTimeDisplay, "instantly");
  const fast = estimate("xK9!");
  assert.match(fast.crackTimeDisplay, /^(instantly|\d+ (seconds?|minutes?))$/);
  const slow = estimate("9t$Kq2mZw#pL5vXrH8kQ2wZn4");
  assert.ok(/centur(y|ies)|years|billions/.test(slow.crackTimeDisplay), slow.crackTimeDisplay);
});

test("estimation is pure: repeated calls agree", () => {
  assert.deepEqual(estimate("Blue7river!"), estimate("Blue7river!"));
});
