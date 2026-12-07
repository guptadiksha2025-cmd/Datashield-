/* DataShield Global DLP Selection & Copy Protection Guard (Employee Portal) */
(function () {
  if (window.DS_ACTOR_TYPE !== "EMPLOYEE" || !window.DS_DATA_UNLOCKED) return;

  const PROTECTED_SELECTOR = "#T, #docContent, .ds-table, table, pre, .dlp-protected, .honeytoken-cell, [data-dlp-protected='true']";
  const IGNORE_SELECTOR = "nav, .ds-navbar, footer, button, a, select, input, textarea:not(.dlp-protected)";
  const ALWAYS_PROTECTED = "#T, #docContent, .dlp-protected, .honeytoken-cell, [data-dlp-protected='true']";

  let busy = false;
  let pointerSelecting = false;
  let inFlight = false;

  function clearSel() {
    const s = window.getSelection();
    if (s) s.removeAllRanges();
  }

  function isProtectedNode(node) {
    if (!node) return false;
    const el = node.nodeType === 3 ? node.parentElement : node;
    if (!el || !el.closest) return false;
    if (el.closest(IGNORE_SELECTOR) && !el.closest("#T .data-cell")) return false;
    if (el.closest(".dlp-exempt") && !el.closest(ALWAYS_PROTECTED)) return false;
    return !!el.closest(PROTECTED_SELECTOR);
  }

  function getSelectedText() {
    const sel = window.getSelection();
    if (!sel || sel.rangeCount === 0) return "";
    return sel.toString().replace(/\u00a0/g, " ").replace(/\s+/g, " ").trim();
  }

  function selectionInsideProtected() {
    const sel = window.getSelection();
    if (!sel || sel.rangeCount === 0) return false;
    const range = sel.getRangeAt(0);
    return (
      isProtectedNode(sel.anchorNode) ||
      isProtectedNode(sel.focusNode) ||
      isProtectedNode(range.commonAncestorContainer)
    );
  }

  function showLockOverlay(seconds, code) {
    busy = true;
    pointerSelecting = false;
    clearSel();

    const existing = document.getElementById("securityOverlay");
    if (existing) {
      const codeEl = document.getElementById("incidentCode");
      if (codeEl) codeEl.textContent = code || "Check admin alerts";
      existing.classList.remove("d-none");
      const clockEl = document.getElementById("overlayClock");
      const banner = document.getElementById("lockBanner");
      if (banner) {
        banner.classList.remove("d-none");
        banner.classList.add("d-flex");
      }
      const end = Date.now() + Math.max(1, seconds || 300) * 1000;
      (function tick() {
        const left = Math.max(0, Math.ceil((end - Date.now()) / 1000));
        const fmt = String(Math.floor(left / 60)).padStart(2, "0") + ":" + String(left % 60).padStart(2, "0");
        if (clockEl) clockEl.textContent = fmt;
        const c2 = document.getElementById("clock");
        if (c2) c2.textContent = fmt;
        if (left > 0) setTimeout(tick, 250);
        else window.location.assign("/access");
      })();
      return;
    }

    const overlay = document.createElement("div");
    overlay.id = "dsGlobalDlpOverlay";
    overlay.style.cssText =
      "position:fixed;inset:0;background:rgba(11,37,69,0.94);z-index:10000;display:flex;align-items:center;justify-content:center;padding:16px;";
    overlay.innerHTML = `
      <div style="background:#fff;border-radius:14px;max-width:460px;width:100%;padding:28px;text-align:center;box-shadow:0 20px 50px rgba(0,0,0,.35);">
        <div style="font-size:44px;color:#b91c1c;margin-bottom:8px;">&#128737;</div>
        <small style="text-transform:uppercase;color:#b91c1c;font-weight:700;letter-spacing:.05em;">DataShield &middot; DLP Response</small>
        <h2 style="font-size:1.35rem;font-weight:700;color:#b91c1c;margin:6px 0 8px;">DATA ACCESS BLOCKED</h2>
        <p style="font-size:.9rem;color:#64748b;margin-bottom:12px;">
          Selecting or copying protected organizational data with a mouse or keyboard is prohibited by DataShield DLP.
        </p>
        <div id="dsGlobalDlpClock" style="font-size:2.4rem;font-weight:700;font-family:monospace;color:#b91c1c;margin:10px 0;">05:00</div>
        <p style="font-size:.85rem;color:#64748b;margin-bottom:6px;">Incident reported to the administrator. Only an administrator can release this lock.</p>
        <p style="font-size:.9rem;margin:0;">Incident code: <strong style="font-family:monospace;" id="dsGlobalDlpCode"></strong></p>
      </div>`;
    document.body.appendChild(overlay);
    document.getElementById("dsGlobalDlpCode").textContent = code || "Check admin alerts";

    const end = Date.now() + Math.max(1, seconds || 300) * 1000;
    const clockEl = document.getElementById("dsGlobalDlpClock");
    (function tick() {
      const left = Math.max(0, Math.ceil((end - Date.now()) / 1000));
      clockEl.textContent = String(Math.floor(left / 60)).padStart(2, "0") + ":" + String(left % 60).padStart(2, "0");
      if (left > 0) setTimeout(tick, 250);
      else window.location.assign("/access");
    })();
  }

  async function triggerLock(selectedText, source, copyAttempt) {
    if (busy || inFlight) return;
    inFlight = true;
    clearSel();
    try {
      const resp = await fetch("/api/dlp/selection-lock", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          selected_text: (selectedText || "data selection").slice(0, 1000),
          page: window.location.pathname,
          source: source,
          copy_attempt: !!copyAttempt,
        }),
      });
      const data = await resp.json();
      if (data.triggered || data.locked) {
        showLockOverlay(data.remaining || 300, data.incident_code);
      }
    } catch (_) {
      showLockOverlay(300, "DLP-LOCK");
    } finally {
      inFlight = false;
    }
  }

  function checkSelection(source) {
    if (busy || !pointerSelecting) return;
    const text = getSelectedText();
    const hasHoneytokenMarker = /\b(?:REF-|SAMPLE-|ACCT_DECOY_|DOC_DECOY_)/i.test(text);
    if (!hasHoneytokenMarker && !selectionInsideProtected()) return;
    if (text.length >= 2) {
      triggerLock(text, source, false);
    }
  }

  function onPointerDown(e) {
    if (busy || e.button !== 0) return;
    if (isProtectedNode(e.target)) {
      pointerSelecting = true;
    }
  }

  function onPointerUp() {
    if (!pointerSelecting || busy) return;
    checkSelection("mouse-drag-selection-release");
    setTimeout(() => {
      if (!busy) pointerSelecting = false;
    }, 300);
  }

  document.addEventListener("pointerdown", onPointerDown, true);
  document.addEventListener("mousedown", onPointerDown, true);
  document.addEventListener("pointermove", () => { if (pointerSelecting && !busy) checkSelection("mouse-drag-selection-live"); }, true);
  document.addEventListener("mousemove", () => { if (pointerSelecting && !busy) checkSelection("mouse-drag-selection-move"); }, true);
  document.addEventListener("selectionchange", () => { if (pointerSelecting && !busy) checkSelection("mouse-selectionchange"); }, true);
  document.addEventListener("pointerup", onPointerUp, true);
  document.addEventListener("mouseup", onPointerUp, true);

  // Also block and lock on copy / cut / right-click contextmenu on protected data
  document.addEventListener("copy", (e) => {
    if (busy) { e.preventDefault(); return; }
    if (selectionInsideProtected() || isProtectedNode(e.target)) {
      e.preventDefault();
      const text = getSelectedText() || "clipboard copy attempt";
      triggerLock(text, "clipboard-copy-event", true);
    }
  }, true);

  document.addEventListener("cut", (e) => {
    if (busy) { e.preventDefault(); return; }
    if (selectionInsideProtected() || isProtectedNode(e.target)) {
      e.preventDefault();
      triggerLock(getSelectedText() || "clipboard cut attempt", "clipboard-cut-event", true);
    }
  }, true);
})();
