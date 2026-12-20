(function () {
  function updateClock() {
    const el = document.getElementById("utc-clock");
    if (!el) return;
    const now = new Date();
    const hh = String(now.getUTCHours()).padStart(2, "0");
    const mm = String(now.getUTCMinutes()).padStart(2, "0");
    const ss = String(now.getUTCSeconds()).padStart(2, "0");
    el.textContent = `${hh}:${mm}:${ss} UTC`;
  }
  updateClock();
  setInterval(updateClock, 1000);

  document.querySelectorAll("[data-fill-ioc]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = document.getElementById("ioc-indicator");
      if (target) {
        target.value = btn.getAttribute("data-fill-ioc") || "";
        target.focus();
      }
    });
  });

  document.querySelectorAll("[data-fill-asset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const hostInput = document.getElementById("audit-target-host");
      const stackInput = document.getElementById("audit-software-stack");
      const expSelect = document.getElementById("audit-exposure");
      if (hostInput) hostInput.value = btn.getAttribute("data-host") || "";
      if (stackInput) stackInput.value = btn.getAttribute("data-stack") || "";
      if (expSelect) expSelect.value = btn.getAttribute("data-exposure") || "EXTERNAL";
    });
  });
})();
