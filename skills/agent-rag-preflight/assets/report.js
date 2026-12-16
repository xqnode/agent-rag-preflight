/* agent-rag-preflight — Offline Interactive Controls (zero external dependencies) */
(function () {
  "use strict";

  var STORAGE_KEY = "agent_rag_preflight_theme";
  var root = document.documentElement;
  var themeBtn = document.getElementById("btn-theme");
  var copyBtn = document.getElementById("btn-copy-md");
  var toggleAllBtn = document.getElementById("btn-toggle-all");
  var searchInput = document.getElementById("filter-search");
  var resetBtn = document.getElementById("btn-reset-filters");
  var emptyState = document.getElementById("findings-empty");
  var visibleCounter = document.getElementById("findings-count");

  var zoneBtns = Array.prototype.slice.call(document.querySelectorAll("[data-filter-zone]"));
  var sevBtns = Array.prototype.slice.call(document.querySelectorAll("[data-filter-sev]"));
  var zoneTiles = Array.prototype.slice.call(document.querySelectorAll(".zone-tile[data-zone]"));
  var findings = Array.prototype.slice.call(document.querySelectorAll(".finding-item"));
  var jumpBtns = Array.prototype.slice.call(document.querySelectorAll("[data-jump-finding]"));

  var state = { zone: "all", sev: "all", query: "" };
  var ui = {
    theme_light: "Light theme",
    theme_dark: "Dark theme",
    expand_all: "Expand all",
    collapse_all: "Collapse all",
    copy_md: "Copy Markdown",
    copied_md: "Copied Markdown",
    copy_fail: "Copy failed",
    shown_tpl: "{shown} of {total} shown",
  };

  function readPayloadData() {
    var node = document.getElementById("preflight-markdown-data");
    if (!node) return {};
    try {
      var parsed = JSON.parse(node.textContent || "{}");
      return parsed && typeof parsed === "object" ? parsed : {};
    } catch (_err) {
      return {};
    }
  }

  (function loadUiLabels() {
    var data = readPayloadData();
    if (!data.ui || typeof data.ui !== "object") return;
    Object.keys(ui).forEach(function (k) {
      if (typeof data.ui[k] === "string" && data.ui[k]) ui[k] = data.ui[k];
    });
  })();

  function safeGetStorage(key) {
    try {
      return window.localStorage.getItem(key);
    } catch (_err) {
      return null;
    }
  }

  function safeSetStorage(key, val) {
    try {
      window.localStorage.setItem(key, val);
    } catch (_err) {
      /* Ignore file:// storage restrictions cleanly. */
    }
  }

  function applyTheme(theme) {
    root.setAttribute("data-theme", theme);
    if (themeBtn) {
      var isDark = theme === "dark";
      themeBtn.textContent = isDark ? ui.theme_light : ui.theme_dark;
      themeBtn.setAttribute("aria-pressed", String(isDark));
    }
  }

  function initTheme() {
    var saved = safeGetStorage(STORAGE_KEY);
    if (saved === "light" || saved === "dark") {
      applyTheme(saved);
      return;
    }
    var prefersDark =
      window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
    applyTheme(prefersDark ? "dark" : "light");
  }

  function updateToggleAllLabel() {
    if (!toggleAllBtn) return;
    var shown = findings.filter(function (el) {
      return !el.hidden;
    });
    var allOpen =
      shown.length > 0 &&
      shown.every(function (el) {
        return el.open;
      });
    toggleAllBtn.textContent = allOpen ? ui.collapse_all : ui.expand_all;
  }

  function applyFilters() {
    var q = state.query.trim().toLowerCase();
    var visible = 0;

    findings.forEach(function (item) {
      var zMatch = state.zone === "all" || item.getAttribute("data-zone") === state.zone;
      var sMatch = state.sev === "all" || item.getAttribute("data-sev") === state.sev;
      var hay = (item.getAttribute("data-search") || "").toLowerCase();
      var qMatch = !q || hay.indexOf(q) !== -1;
      var show = zMatch && sMatch && qMatch;
      item.hidden = !show;
      if (show) visible += 1;
    });

    zoneBtns.forEach(function (btn) {
      var active = btn.getAttribute("data-filter-zone") === state.zone;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-pressed", String(active));
    });

    zoneTiles.forEach(function (tile) {
      var active = tile.getAttribute("data-zone") === state.zone;
      tile.classList.toggle("is-selected", active);
      tile.setAttribute("aria-pressed", String(active));
    });

    sevBtns.forEach(function (btn) {
      var active = btn.getAttribute("data-filter-sev") === state.sev;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-pressed", String(active));
    });

    if (visibleCounter) {
      visibleCounter.textContent = ui.shown_tpl
        .replace("{shown}", String(visible))
        .replace("{total}", String(findings.length));
    }
    if (emptyState && findings.length > 0) {
      emptyState.hidden = visible > 0;
    }
    updateToggleAllLabel();
  }

  function readMarkdownPayload() {
    var parsed = readPayloadData();
    return typeof parsed.markdown === "string" ? parsed.markdown : "";
  }

  function copyWithFallback(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard
        .writeText(text)
        .then(function () {
          return true;
        })
        .catch(function () {
          return legacyCopy(text);
        });
    }
    return Promise.resolve(legacyCopy(text));
  }

  function legacyCopy(text) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    try {
      return Boolean(document.execCommand("copy"));
    } catch (_err) {
      return false;
    } finally {
      document.body.removeChild(ta);
    }
  }

  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      applyTheme(next);
      safeSetStorage(STORAGE_KEY, next);
    });
  }

  if (copyBtn) {
    copyBtn.addEventListener("click", function () {
      var md = readMarkdownPayload();
      if (!md) return;
      copyWithFallback(md).then(function (ok) {
        copyBtn.textContent = ok ? ui.copied_md : ui.copy_fail;
        window.setTimeout(function () {
          copyBtn.textContent = ui.copy_md;
        }, 1800);
      });
    });
  }

  zoneBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      state.zone = btn.getAttribute("data-filter-zone") || "all";
      applyFilters();
    });
  });

  zoneTiles.forEach(function (tile) {
    tile.addEventListener("click", function () {
      var target = tile.getAttribute("data-zone") || "all";
      state.zone = state.zone === target ? "all" : target;
      applyFilters();
      var ledger = document.getElementById("findings-section");
      if (ledger && state.zone !== "all") {
        ledger.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    });
  });

  sevBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      state.sev = btn.getAttribute("data-filter-sev") || "all";
      applyFilters();
    });
  });

  if (searchInput) {
    searchInput.addEventListener("input", function () {
      state.query = searchInput.value || "";
      applyFilters();
    });
  }

  if (toggleAllBtn) {
    toggleAllBtn.addEventListener("click", function () {
      var shown = findings.filter(function (el) {
        return !el.hidden;
      });
      var allOpen =
        shown.length > 0 &&
        shown.every(function (el) {
          return el.open;
        });
      shown.forEach(function (el) {
        el.open = !allOpen;
      });
      updateToggleAllLabel();
    });
  }

  findings.forEach(function (el) {
    el.addEventListener("toggle", updateToggleAllLabel);
  });

  if (resetBtn) {
    resetBtn.addEventListener("click", function () {
      state.zone = "all";
      state.sev = "all";
      state.query = "";
      if (searchInput) searchInput.value = "";
      applyFilters();
    });
  }

  jumpBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      var targetId = btn.getAttribute("data-jump-finding");
      if (!targetId) return;
      state.zone = "all";
      state.sev = "all";
      state.query = "";
      if (searchInput) searchInput.value = "";
      applyFilters();
      var el = document.getElementById(targetId);
      if (el) {
        el.open = true;
        el.scrollIntoView({ behavior: "smooth", block: "center" });
        updateToggleAllLabel();
      }
    });
  });

  var printClosed = [];
  window.addEventListener("beforeprint", function () {
    printClosed = findings.filter(function (el) {
      return !el.open;
    });
    findings.forEach(function (el) {
      el.hidden = false;
      el.open = true;
    });
    if (emptyState) emptyState.hidden = true;
  });
  window.addEventListener("afterprint", function () {
    printClosed.forEach(function (el) {
      el.open = false;
    });
    printClosed = [];
    applyFilters();
  });

  initTheme();
  applyFilters();
})();
