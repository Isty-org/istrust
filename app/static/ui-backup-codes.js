
(() => {
  const source = document.getElementById("backup-codes");
  if (!source) return;
  const text = () => Array.from(source.querySelectorAll("code"), code => code.textContent).join("\n");
  const download = document.getElementById("download-backup-codes");
  if (download) {
    download.hidden = false;
    download.addEventListener("click", () => {
      const url = URL.createObjectURL(new Blob([text()], { type: "text/plain;charset=utf-8" }));
      const link = document.createElement("a");
      link.href = url;
      link.download = download.dataset.filename || "account-backup-codes.txt";
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
  }
  const copy = document.getElementById("copy-backup-codes");
  const status = document.getElementById("backup-copy-status");
  if (copy && navigator.clipboard && window.isSecureContext) {
    copy.hidden = false;
    copy.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(text());
        if (status) status.textContent = status.dataset.success;
      } catch {
        if (status) status.textContent = status.dataset.failure;
      }
    });
  }
  const print = document.getElementById("print-backup-codes");
  if (print && window.print) {
    print.hidden = false;
    print.addEventListener("click", () => window.print());
  }
})();
