// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)

// Theme, before first paint: index.html loads this synchronously in <head>. The class on <html> is the product default
// (dark); this restores an explicit choice made earlier, from the same localStorage key the UI store writes
// (src/store/ui.ts). Run any later, a light-theme session would flash the dark ground on every reload.
// It is a file of its own because the server's content security policy runs no scripts written into the page.
(function () {
  try {
    var t = localStorage.getItem("basalt.theme");
    if (t !== "light" && t !== "dark") return;
    var r = document.documentElement;
    r.classList.toggle("dark", t === "dark");
    r.classList.toggle("light", t === "light");
    r.style.colorScheme = t;
  } catch (e) {
    /* storage disabled: the default in the class attribute stands */
  }
})();
