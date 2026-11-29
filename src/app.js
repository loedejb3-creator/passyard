import { estimate } from "./core.js";

const $pw = document.getElementById("pw");
const $toggle = document.getElementById("toggle");
const $verdict = document.getElementById("verdict");
const $crack = document.getElementById("crack");
const $entropy = document.getElementById("entropy");
const $feedback = document.getElementById("feedback");
const segs = document.querySelectorAll(".seg");

const LEVEL_COLORS = ["#e5534b", "#e5823f", "#d4b13f", "#7fbf5f", "#4cc38a"];
const LABELS = ["very weak", "weak", "fair", "strong", "excellent"];

function update() {
  const r = estimate($pw.value);
  segs.forEach((seg, i) => {
    seg.style.background = $pw.value && i <= r.score ? LEVEL_COLORS[r.score] : "transparent";
  });

  if (r.verdict === "empty") {
    $verdict.textContent = "Enter a password…";
    $crack.textContent = "";
    $entropy.textContent = "";
  } else {
    $verdict.textContent = LABELS[r.score];
    $verdict.style.color = LEVEL_COLORS[r.score];
    $crack.textContent = "offline crack estimate: " + r.crackTimeDisplay;
    $entropy.textContent = r.entropyBits + " bits of estimated entropy";
  }

  $feedback.innerHTML = "";
  for (const f of r.feedback) {
    const li = document.createElement("li");
    li.textContent = f;
    $feedback.appendChild(li);
  }
}

$pw.addEventListener("input", update);

$toggle.addEventListener("click", () => {
  const show = $pw.type === "password";
  $pw.type = show ? "text" : "password";
  $toggle.textContent = show ? "Hide" : "Show";
});

update();
