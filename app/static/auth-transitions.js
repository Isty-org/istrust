
// Animate only the existing entry pages; recovery and code submission navigate normally.
window.addEventListener('pageswap', (event) => {
  const transition = event.viewTransition;
  if (!transition) return;
  transition.ready.catch(() => {});
  const destination = event.activation?.entry.url;
  if (!destination || !['/ui/login', '/ui/register'].includes(new URL(destination).pathname)) {
    transition.skipTransition();
  }
});

// Cancellation (for example another navigation) is a normal lifecycle outcome.
window.addEventListener('pagereveal', (event) => {
  event.viewTransition?.ready.catch(() => {});
});
