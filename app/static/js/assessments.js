(function () {
  "use strict";

  const page = document.querySelector("[data-assessments-page]");
  if (!page) return;

  const form = document.getElementById("assessments-filter-form");
  const reset = document.getElementById("assessments-reset");
  if (!form) return;

  const key = "deceptiscan:assessments:filters:" + window.location.pathname;
  const params = new URLSearchParams(window.location.search);
  const hasFilters = ["q", "level", "sort", "per_page", "page"].some((name) => params.has(name));

  if (!hasFilters) {
    try {
      const saved = localStorage.getItem(key);
      if (saved) {
        const savedParams = new URLSearchParams(saved);
        const target = window.location.pathname + (savedParams.toString() ? "?" + savedParams.toString() : "");
        const current = window.location.pathname + window.location.search;
        if (target !== current) {
          window.location.replace(target);
          return;
        }
      }
    } catch (_) {
      /* ignore storage errors */
    }
  }

  const persist = () => {
    try {
      const data = new FormData(form);
      const next = new URLSearchParams();
      ["q", "level", "sort", "per_page"].forEach((name) => {
        const value = String(data.get(name) || "").trim();
        if (value) next.set(name, value);
      });
      const pageValue = params.get("page");
      if (pageValue && pageValue !== "1") next.set("page", pageValue);
      const serialized = next.toString();
      if (serialized) localStorage.setItem(key, serialized);
      else localStorage.removeItem(key);
    } catch (_) {
      /* ignore storage errors */
    }
  };

  form.addEventListener("submit", () => {
    try {
      const data = new FormData(form);
      const next = new URLSearchParams();
      ["q", "level", "sort", "per_page"].forEach((name) => {
        const value = String(data.get(name) || "").trim();
        if (value) next.set(name, value);
      });
      localStorage.setItem(key, next.toString());
    } catch (_) {}
  });

  form.querySelectorAll("select").forEach((select) => {
    select.addEventListener("change", () => {
      // reset page when filter changes
      const url = new URL(window.location.href);
      url.searchParams.delete("page");
      const data = new FormData(form);
      ["q", "level", "sort", "per_page"].forEach((name) => {
        const value = String(data.get(name) || "").trim();
        if (value) url.searchParams.set(name, value);
        else url.searchParams.delete(name);
      });
      try { localStorage.setItem(key, url.searchParams.toString()); } catch (_) {}
      window.location.assign(url.toString());
    });
  });

  if (reset) {
    reset.addEventListener("click", () => {
      try { localStorage.removeItem(key); } catch (_) {}
    });
  }

  persist();
})();
