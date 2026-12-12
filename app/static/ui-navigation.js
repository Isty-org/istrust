
(() => {
  "use strict";
  window.authNavigate = (url) => window.location.assign(url);
  window.authReload = () => window.location.reload();
  window.authFetch = (url, options) => window.fetch(url, options);
})();
