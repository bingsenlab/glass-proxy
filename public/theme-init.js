(function () {
  try {
    var storedPreset = localStorage.getItem("glassproxy.themePreset");
    var preset = storedPreset === "prism-glass" ? "prism-glass" : "frosted-grid";
    document.documentElement.dataset.theme = preset;

    var storedAtmo = localStorage.getItem("glassproxy.prismAtmosphere");
    var validAtmo =
      storedAtmo === "sage-coral" ||
      storedAtmo === "neutral-aurora" ||
      storedAtmo === "frost-olive" ||
      storedAtmo === "rose-mint"
        ? storedAtmo
        : "sage-coral";
    document.documentElement.dataset.prismAtmosphere = validAtmo;

    var storedTheme = localStorage.getItem("glassproxy.theme");
    var meta = document.querySelector('meta[name="color-scheme"]');
    var resolved = "light";
    if (storedTheme === "dark" || storedTheme === "light") {
      if (meta) meta.setAttribute("content", storedTheme);
      resolved = storedTheme;
    } else {
      if (meta) meta.setAttribute("content", "light dark");
      if (
        typeof window !== "undefined" &&
        typeof window.matchMedia === "function" &&
        window.matchMedia("(prefers-color-scheme: dark)").matches
      ) {
        resolved = "dark";
      }
    }
    document.documentElement.dataset.resolvedTheme = resolved;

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
