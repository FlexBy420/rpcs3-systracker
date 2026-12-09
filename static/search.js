"use strict";

document.addEventListener("DOMContentLoaded", () => {
  const form = document.querySelector("form.find");
  if (!form) return;

  const root = form.dataset.root;
  const input = form.querySelector("input");
  const results = form.querySelector(".results");
  const limit = 30;
  let loading = null;

  form.hidden = false;

  function loadIndex() {
    if (!loading) {
      loading = new Promise((resolve, reject) => {
        const script = document.createElement("script");
        script.src = root + "search-index.js";
        script.onload = () => resolve(window.SEARCH_INDEX);
        script.onerror = reject;
        document.head.append(script);
      });
    }
    return loading;
  }

  function hex(number, width) {
    return "0x" + number.toString(16).toUpperCase().padStart(width, "0");
  }

  function describe(index, [name, status, lib, id]) {
    const [statusKey, statusLabel] = index.statuses[status];
    if (lib < 0) {
      return { name, statusKey, statusLabel, detail: `Syscall ${id} | ${hex(id, 3)}`, url: `${root}syscalls.html#sc-${id}` };
    }
    const [libName, slug] = index.libs[lib];
    return { name, statusKey, statusLabel, detail: `${libName} | 0x${id}`, url: `${root}lib/${slug}.html#fn-${id}` };
  }

  function syscallNumber(query) {
    if (/^0x[0-9a-f]+$/.test(query)) return parseInt(query, 16);
    if (/^\d+$/.test(query)) return parseInt(query, 10);
    return NaN;
  }

  function rank(query, [name, , lib, id]) {
    const lower = name.toLowerCase();
    if (lower === query) return 0;
    if (lib < 0 && syscallNumber(query) === id) return 0;
    if (lib >= 0 && id.toLowerCase() === query.replace(/^0x/, "")) return 0;
    if (lower.startsWith(query)) return 1;
    if (lower.includes(query)) return 2;
    return -1;
  }

  function search(index, query) {
    const matches = [];
    for (const item of index.items) {
      const score = rank(query, item);
      if (score >= 0) matches.push([score, item]);
    }
    matches.sort((a, b) => a[0] - b[0] || a[1][0].length - b[1][0].length);
    return { total: matches.length, items: matches.slice(0, limit).map(([, item]) => describe(index, item)) };
  }

  function render({ total, items }) {
    results.replaceChildren();
    for (const item of items) {
      const link = document.createElement("a");
      link.className = "result";
      link.href = item.url;
      const text = document.createElement("div");
      const name = document.createElement("b");
      name.textContent = item.name;
      const detail = document.createElement("small");
      detail.textContent = item.detail;
      text.append(name, detail);
      const badge = document.createElement("span");
      badge.className = `st st-${item.statusKey}`;
      badge.textContent = item.statusLabel;
      link.append(text, badge);
      results.append(link);
    }
    const footer = document.createElement("p");
    footer.className = "result-count";
    footer.textContent = total ? `${total} matches${total > limit ? `, showing ${limit}` : ""}` : "No matches";
    results.append(footer);
    results.hidden = false;
  }

  async function update() {
    const query = input.value.trim().toLowerCase();
    if (!query) {
      results.hidden = true;
      return;
    }
    const index = await loadIndex();
    if (input.value.trim().toLowerCase() === query) render(search(index, query));
  }

  input.addEventListener("focus", () => { loadIndex(); update(); });
  input.addEventListener("input", update);
  input.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      results.hidden = true;
      input.blur();
    }
  });
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const first = results.querySelector("a.result");
    if (first) window.location.href = first.href;
  });
  document.addEventListener("click", (event) => {
    if (!form.contains(event.target)) results.hidden = true;
  });
});
