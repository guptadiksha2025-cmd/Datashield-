/* DataShield UI Utilities: Document Upload Progress & Live Status Refresh */
document.addEventListener("DOMContentLoaded", function () {
  const uploadForm = document.getElementById("ds-upload-form");
  if (uploadForm) {
    uploadForm.addEventListener("submit", function (e) {
      const progressWrap = document.getElementById("ds-upload-progress-wrap");
      const progressBar = document.getElementById("ds-upload-progress-bar");
      const submitBtn = uploadForm.querySelector('button[type="submit"]');
      if (progressWrap && progressBar) {
        progressWrap.classList.remove("d-none");
        progressBar.style.width = "65%";
        progressBar.textContent = "Uploading & running automatic security scan...";
      }
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.textContent = "Scanning Document...";
      }
    });
  }

  // Poll any document rows marked SCANNING or UPLOADED
  const scanningBadges = document.querySelectorAll("[data-poll-doc]");
  scanningBadges.forEach(function (el) {
    const docCode = el.getAttribute("data-poll-doc");
    const timer = setInterval(function () {
      fetch(`/documents/${encodeURIComponent(docCode)}/status`)
        .then((r) => (r.ok ? r.json() : null))
        .then((data) => {
          if (!data) return;
          if (data.scan_status !== "SCANNING" && data.scan_status !== "UPLOADED") {
            clearInterval(timer);
            window.location.reload();
          }
        })
        .catch(() => clearInterval(timer));
    }, 2500);
  });
});
