(function () {
  function digitsOf(raw) {
    return String(raw || "").replace(/\D/g, "");
  }

  function mountCodeSlots(root, options) {
    const length = options.length || 8;
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const settle = (options.settle || 0.3) * 1000;
    const cascade = options.cascade == null ? 20 : options.cascade;
    let slots = Array.from({ length: length }, () => "");
    let active = 0;
    let status = "idle";
    let focused = false;
    let locked = false;

    root.className = "code-slots" + (options.className ? " " + options.className : "");
    root.innerHTML = "";
    const row = document.createElement("div");
    row.className = "code-slots__row";
    row.dataset.status = "idle";
    const input = document.createElement("input");
    input.className = "code-slots__input";
    input.type = "text";
    input.inputMode = "numeric";
    input.autocomplete = "one-time-code";
    input.setAttribute("aria-label", options.ariaLabel || "One-time code");
    input.maxLength = length;
    const cells = [];
    for (let i = 0; i < length; i += 1) {
      const slot = document.createElement("span");
      slot.className = "code-slots__slot";
      const fill = document.createElement("span");
      fill.className = "code-slots__fill";
      const digit = document.createElement("span");
      digit.className = "code-slots__digit";
      slot.append(fill, digit);
      cells.push({ slot: slot, fill: fill, digit: digit });
      row.appendChild(slot);
    }
    const wash = document.createElement("span");
    wash.className = "code-slots__wash";
    wash.setAttribute("aria-hidden", "true");
    wash.innerHTML = '<span class="code-slots__check"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12.5 9.2 17 19 7" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/></svg></span>';
    const caret = document.createElement("span");
    caret.className = "code-slots__caret";
    caret.setAttribute("aria-hidden", "true");
    caret.innerHTML = '<span class="code-slots__caret-line"></span>';
    row.append(input, wash, caret);
    root.appendChild(row);

    function paintTheme() {
      const style = getComputedStyle(document.body);
      const accent = (options.accentColor || style.getPropertyValue("--accent") || "#f5f5f5").trim();
      root.style.setProperty("--cs-accent", accent);
      root.style.setProperty("--cs-ink", options.inkColor || "#f5f5f5");
      root.style.setProperty("--cs-slot", options.slotColor || "rgba(0,0,0,0.38)");
      root.style.setProperty("--cs-digit", options.digitColor || "#18181b");
      root.style.setProperty("--cs-danger", options.dangerColor || "#ff3b30");
    }

    function paint() {
      row.dataset.status = status;
      row.dataset.focused = focused ? "" : undefined;
      cells.forEach((cell, index) => {
        const char = slots[index];
        cell.digit.textContent = char;
        cell.slot.dataset.filled = char ? "" : undefined;
        cell.slot.dataset.active = focused && index === active && status !== "success" ? "" : undefined;
      });
      const showCaret = focused && !locked && status !== "success" && !slots[active];
      caret.dataset.show = showCaret ? "" : undefined;
      const width = cells[0].slot.offsetWidth || 0;
      caret.style.left = (active * (width + gap()) + width / 2) + "px";
      input.setAttribute("aria-invalid", status === "error" ? "true" : "false");
      input.disabled = locked;
    }

    function gap() {
      const value = parseFloat(getComputedStyle(row).columnGap || getComputedStyle(row).gap || "8");
      return Number.isFinite(value) ? value : 8;
    }

    function dropFill(index) {
      const fill = cells[index].fill;
      fill.getAnimations().forEach((item) => item.cancel());
      fill.style.animation = "none";
      fill.style.transform = "scale(0)";
    }

    function wipe() {
      slots = Array.from({ length: length }, () => "");
      active = 0;
      status = "idle";
      locked = false;
      delete wash.dataset.show;
      cells.forEach((_, index) => dropFill(index));
      paint();
    }

    function land(index) {
      const fill = cells[index].fill;
      fill.getAnimations().forEach((item) => item.cancel());
      fill.style.transform = "scale(0)";
      if (reduce) {
        fill.style.transform = "scale(1)";
        return;
      }
      fill.animate(
        [{ transform: "scale(0)" }, { transform: "scale(1.08)" }, { transform: "scale(1)" }],
        { duration: settle, easing: "cubic-bezier(0.23, 1, 0.32, 1)", fill: "forwards" }
      );
    }

    function emit(done) {
      const code = slots.join("");
      if (options.onChange) options.onChange(code);
      if (done && options.onComplete) options.onComplete(code);
    }

    function insert(raw, from) {
      if (locked || status === "success") return;
      const chars = digitsOf(raw);
      if (!chars) return;
      const start = from == null ? active : from;
      let index = start;
      const touched = [];
      for (const char of chars) {
        if (index >= length) break;
        slots[index] = char;
        touched.push(index);
        index += 1;
      }
      if (!touched.length) return;
      const full = slots.every(Boolean);
      active = Math.min(index, length - 1);
      status = "idle";
      paint();
      touched.forEach((slot, step) => {
        window.setTimeout(() => land(slot), reduce ? 0 : step * cascade);
      });
      emit(full);
    }

    function clearAt(index, stepBack) {
      if (!slots[index]) {
        if (stepBack) active = index;
        paint();
        return;
      }
      slots[index] = "";
      dropFill(index);
      if (stepBack) active = index;
      status = "idle";
      paint();
      emit(false);
    }

    input.addEventListener("keydown", (event) => {
      if (locked || event.metaKey || event.ctrlKey || event.altKey) return;
      if (/^[0-9]$/.test(event.key)) {
        event.preventDefault();
        insert(event.key);
      } else if (event.key === "Backspace") {
        event.preventDefault();
        if (slots[active]) clearAt(active, false);
        else if (active > 0) clearAt(active - 1, true);
      } else if (event.key === "ArrowLeft") {
        event.preventDefault();
        active = Math.max(active - 1, 0);
        paint();
      } else if (event.key === "ArrowRight") {
        event.preventDefault();
        active = Math.min(active + 1, length - 1);
        paint();
      }
    });
    input.addEventListener("paste", (event) => {
      event.preventDefault();
      insert((event.clipboardData || window.clipboardData).getData("text"), 0);
    });
    input.addEventListener("input", () => {
      const value = digitsOf(input.value);
      input.value = "";
      if (value) insert(value, value.length === 1 ? active : 0);
    });
    input.addEventListener("focus", () => {
      focused = true;
      paint();
    });
    input.addEventListener("blur", () => {
      focused = false;
      paint();
    });
    row.addEventListener("mousedown", (event) => {
      if (locked) return;
      event.preventDefault();
      const rect = row.getBoundingClientRect();
      const width = cells[0].slot.getBoundingClientRect().width + gap();
      const index = Math.floor((event.clientX - rect.left) / width);
      const firstEmpty = slots.indexOf("");
      const limit = firstEmpty === -1 ? length - 1 : firstEmpty;
      active = Math.max(0, Math.min(index, limit));
      input.focus();
      paint();
    });

    function setStatus(next) {
      status = next;
      if (next === "success") {
        locked = true;
        wash.dataset.show = "";
        paint();
        window.setTimeout(() => {
          if (status === "success") wipe();
        }, 720);
        return;
      }
      if (next === "error") {
        paint();
        const filled = slots.map((char, index) => (char ? index : -1)).filter((index) => index >= 0).reverse();
        filled.forEach((index, step) => {
          window.setTimeout(() => {
            slots[index] = "";
            dropFill(index);
            paint();
          }, reduce ? 0 : step * cascade);
        });
        window.setTimeout(() => {
          wipe();
          emit(false);
        }, reduce ? 180 : Math.max(cascade * Math.max(filled.length, 1), 220));
        return;
      }
      locked = false;
      delete wash.dataset.show;
      paint();
    }

    function press(key) {
      if (key === "Backspace") {
        if (slots[active]) clearAt(active, false);
        else if (active > 0) clearAt(active - 1, true);
        return;
      }
      if (/^[0-9]$/.test(key)) insert(key);
    }

    paintTheme();
    paint();
    if (options.autoFocus) input.focus();
    return { setStatus: setStatus, paintTheme: paintTheme, focus: () => input.focus(), press: press };
  }

  window.mountCodeSlots = mountCodeSlots;
})();
