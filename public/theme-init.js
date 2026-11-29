(function () {
  try {
    var storedTheme = localStorage.getItem("glassproxy.theme");
    var meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) {
      if (storedTheme === "dark" || storedTheme === "light") {
        meta.setAttribute("content", storedTheme);
      } else {
        meta.setAttribute("content", "light dark");
      }
    }
    var storedLocale = localStorage.getItem("glassproxy.locale");
    if (storedLocale === "zh-CN" || storedLocale === "en") {
      document.documentElement.lang = storedLocale;
    } else if (typeof navigator !== "undefined" && /^zh/i.test(navigator.language || "")) {
      document.documentElement.lang = "zh-CN";
    }
    var storedDensity = localStorage.getItem("glassproxy.density");
    if (storedDensity === "compact" || storedDensity === "default" || storedDensity === "comfortable") {
      document.documentElement.dataset.density = storedDensity;
    }
    var storedFont = localStorage.getItem("glassproxy.codeFontSize");
    if (storedFont && /^(11|12|13|14)$/.test(storedFont)) {
      document.documentElement.style.setProperty("--gp-code-size", storedFont + "px");
    }
  } catch (_) {
    // Storage access may be restricted; fall back cleanly to system defaults.
  }
})();
