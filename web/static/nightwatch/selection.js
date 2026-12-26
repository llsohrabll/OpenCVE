(() => {
  const picker = document.querySelector("[data-picker]");
  if (picker) {
    const tools = picker.querySelector("[data-tools]");
    const find = picker.querySelector("[data-find]");
    const state = picker.querySelector("[data-state]");
    const all = picker.querySelector("[data-all]");
    const rows = [...picker.querySelectorAll("[data-group]")];
    const visible = () => [...picker.querySelectorAll("[data-group]:not([hidden]) input:enabled")];
    const update = () => {
      for (const row of rows) {
        row.hidden = (state.value && row.dataset.group !== state.value) ||
          !row.dataset.name.toLowerCase().includes(find.value.toLowerCase().trim());
      }
      const selected = picker.querySelectorAll("input:checked").length;
      const hidden = selected - visible().filter(el => el.checked).length;
      all.textContent = "Select visible (" + visible().length + ")";
      picker.querySelector("[data-count]").textContent = selected + " checked" + (hidden ? " · " + hidden + " hidden" : "");
    };
    tools.hidden = false;
    all.addEventListener("click", () => {
      for (const box of visible()) box.checked = true;
      update();
    });
    picker.querySelector("[data-clear]").addEventListener("click", () => {
      for (const box of picker.querySelectorAll("input:checked")) box.checked = false;
      update();
    });
    picker.addEventListener("input", update);
    window.addEventListener("pageshow", update);
    update();
  }
  const rule = document.querySelector("[data-rule]");
  if (rule) {
    const find = rule.querySelector("[data-find]");
    const update = () => {
      const mode = rule.querySelector("select[name=mode]").value;
      const conditions = rule.querySelector("[data-conditions]");
      conditions.hidden = mode === "all";
      conditions.disabled = conditions.hidden || mode === "off";
      for (const label of rule.querySelectorAll(".sel-scope label")) {
        label.parentElement.hidden = !label.textContent.toLowerCase().includes(find.value.toLowerCase().trim());
      }
      const count = rule.querySelectorAll(".sel-scope input:checked").length;
      rule.querySelector("[data-count]").textContent = count ? count + " chosen" : "All subscriptions";
    };
    rule.addEventListener("input", update);
    window.addEventListener("pageshow", update);
    update();
  }
})();
