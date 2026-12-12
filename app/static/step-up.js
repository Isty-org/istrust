

const confirmationDialog = document.querySelector("[data-stepup-dialog]");
if (confirmationDialog && typeof confirmationDialog.showModal === "function") {
  confirmationDialog.removeAttribute("open");
  confirmationDialog.showModal();
  confirmationDialog.addEventListener("cancel", (event) => {
    event.preventDefault();
    window.authNavigate(confirmationDialog.querySelector(".stepup-close").href);
  });
  confirmationDialog.addEventListener("keydown", (event) => {
    if (event.key !== "Tab") return;
    const targets = [...confirmationDialog.querySelectorAll('a[href], button:not(:disabled), input:not([type="hidden"]), [tabindex="0"]')]
      .filter((element) => element.getClientRects().length > 0);
    const first = targets[0];
    const last = targets[targets.length - 1];
    if (first && event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (last && !event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  });
  const focusTarget = confirmationDialog.querySelector("[autofocus], .stepup-primary:not(:disabled), .stepup-option");
  if (focusTarget) focusTarget.focus();
}
