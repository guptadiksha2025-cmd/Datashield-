/*
 * Consented Keystroke Timing Dynamics Capture (Harmless Verification Exercise Only).
 * Captures ONLY keydown/keyup millisecond timestamps and backspace flag.
 * NEVER records typed characters, passwords, PINs, card numbers, or financial inputs.
 */
document.addEventListener("DOMContentLoaded", function () {
  const inputBox = document.getElementById("ks-typing-input");
  const consentBox = document.getElementById("ks-consent-checkbox");
  const submitBtn = document.getElementById("ks-submit-btn");
  const resetBtn = document.getElementById("ks-reset-btn");
  const resultBox = document.getElementById("ks-result-box");
  if (!inputBox || !submitBtn) return;

  const activeDown = new Map();
  let capturedEvents = [];

  inputBox.addEventListener("keydown", function (e) {
    if (!consentBox || !consentBox.checked) return;
    if (e.repeat) return;
    const now = performance.now();
    activeDown.set(e.code, {
      down_ms: now,
      is_backspace: e.key === "Backspace",
    });
  });

  inputBox.addEventListener("keyup", function (e) {
    if (!consentBox || !consentBox.checked) return;
    const now = performance.now();
    const rec = activeDown.get(e.code);
    if (rec) {
      capturedEvents.push({
        down_ms: rec.down_ms,
        up_ms: now,
        is_backspace: rec.is_backspace,
      });
      activeDown.delete(e.code);
      document.getElementById("ks-event-count").textContent = String(capturedEvents.length);
    }
  });

  if (resetBtn) {
    resetBtn.addEventListener("click", function () {
      capturedEvents = [];
      activeDown.clear();
      inputBox.value = "";
      document.getElementById("ks-event-count").textContent = "0";
      if (resultBox) resultBox.innerHTML = "";
    });
  }

  submitBtn.addEventListener("click", function () {
    if (!consentBox || !consentBox.checked) {
      alert("Please check the consent box before submitting keystroke timing telemetry.");
      return;
    }
    if (capturedEvents.length < 10) {
      alert("Please type the full verification sentence (at least 10 keystrokes) first.");
      return;
    }
    const csrfToken = document.querySelector('meta[name="csrf-token"]').getAttribute("content");
    fetch("/employee/keystroke-exercise", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRFToken": csrfToken,
      },
      body: JSON.stringify({
        consent_given: true,
        prompt_label: "Consented Employee Verification Phrase",
        events: capturedEvents,
      }),
    })
      .then((r) => r.json())
      .then((data) => {
        if (!data.ok) {
          resultBox.innerHTML = `<div class="alert alert-danger">${data.error}</div>`;
          return;
        }
        resultBox.innerHTML = `
          <div class="alert alert-info mb-0">
            <strong>Classification:</strong> ${data.classification} (${data.sample_code})<br>
            <small>${data.status_note}</small><br>
            <small class="text-muted">Mean Dwell: ${data.features.mean_dwell_ms} ms | Mean Flight: ${data.features.mean_flight_ms} ms | Speed: ${data.features.typing_speed_cpm} cpm | Rhythm: ${data.features.rhythm_consistency}</small>
          </div>`;
        setTimeout(() => window.location.reload(), 1200);
      })
      .catch((err) => {
        resultBox.innerHTML = `<div class="alert alert-danger">Submission error: ${err}</div>`;
      });
  });
});
