// NSDeck — routeur SPA des 6 vues Horizon + bascule theme + pont Tauri.
// Donnees statiques (maquettes) ; la navigation suit la spec fonctionnelle.
(() => {
  "use strict";

  const VIEWS = ["hub", "wireshark", "inspecteur", "scanner", "console", "pcap", "capteurs"];
  const DEFAULT_VIEW = "hub";
  const viewEl = document.getElementById("view");
  const bootEl = document.getElementById("boot");

  // ---- Pont Tauri (withGlobalTauri) ----
  const T = () => window.__TAURI__;
  function invoke(cmd, args) {
    const api = T() && T().core && T().core.invoke;
    if (!api) return Promise.reject(new Error("hors Tauri"));
    return api(cmd, args);
  }
  function listen(event, cb) {
    const api = T() && T().event && T().event.listen;
    if (!api) return Promise.resolve(() => {});
    return api(event, cb);
  }

  // ---- Theme (persiste) ----
  const THEME_KEY = "nsdeck.theme";
  function applyTheme(mode) {
    document.documentElement.classList.toggle("dark", mode !== "light");
    try { localStorage.setItem(THEME_KEY, mode); } catch (_) {}
  }
  function toggleTheme() {
    const dark = document.documentElement.classList.contains("dark");
    applyTheme(dark ? "light" : "dark");
  }
  (function initTheme() {
    let saved = "dark";
    try { saved = localStorage.getItem(THEME_KEY) || "dark"; } catch (_) {}
    applyTheme(saved);
  })();

  // ---- Routeur ----
  let current = null;
  let navDepth = 0;   // profondeur d'historique interne (pour le bouton Retour)

  async function navigate(name, { push = true } = {}) {
    if (!VIEWS.includes(name)) name = DEFAULT_VIEW;
    onLeave(current);
    try {
      const res = await fetch(`views/${name}.html`, { cache: "no-cache" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      viewEl.innerHTML = await res.text();
    } catch (e) {
      viewEl.innerHTML =
        `<div class="p-8 text-on-surface">Erreur de chargement de la vue « ${name} » : ${e}</div>`;
    }
    current = name;
    invoke("set_last_view", { name }).catch(() => {});
    if (push && location.hash !== `#/${name}`) {
      history.pushState({ name }, "", `#/${name}`);
      navDepth++;
    }
    afterRender(name);
    window.scrollTo(0, 0);
    if (bootEl) bootEl.classList.add("hidden");
  }

  function routeFromHash() {
    const m = (location.hash || "").match(/^#\/(\w+)/);
    return m && VIEWS.includes(m[1]) ? m[1] : DEFAULT_VIEW;
  }

  window.addEventListener("popstate", () => {
    navDepth = Math.max(0, navDepth - 1);
    navigate(routeFromHash(), { push: false });
  });

  // ---- Bouton Retour global (toutes vues sauf le Hub) ----
  function goBack() {
    if (current === "hub") return;
    if (navDepth > 0) history.back();
    else navigate("hub");
  }
  function updateBackButton(name) {
    let b = document.getElementById("ns-back");
    if (!b) {
      b = document.createElement("button");
      b.id = "ns-back";
      b.type = "button";
      b.setAttribute("aria-label", "Retour");
      b.className = "fixed bottom-6 left-6 z-[55] w-14 h-14 rounded-full bg-surface-container-highest text-on-surface ring-2 ring-primary-container shadow-lg flex items-center justify-center active:scale-95 transition-transform";
      b.innerHTML = '<span class="material-symbols-outlined text-[26px]">arrow_back</span>';
      b.addEventListener("click", goBack);
      document.body.appendChild(b);
    }
    b.classList.toggle("hidden", name === "hub");
  }

  // ---- Normalisation DOM : pose des data-route sur les elements cliquables ----
  function tag(el, route) {
    if (!el) return;
    el.setAttribute("data-route", route);
    el.classList.add("cursor-pointer");
  }
  function byText(root, selector, text) {
    return Array.from(root.querySelectorAll(selector))
      .filter((n) => n.textContent.trim().toLowerCase().includes(text.toLowerCase()));
  }

  function ensureThemeButton(root) {
    // Reutilise le bouton theme du Hub s'il existe.
    const existing = root.querySelector("#btn-theme");
    if (existing) { existing.setAttribute("data-action", "theme"); return; }
    // Sinon, injecte un bouton theme avant l'engrenage de la TopAppBar.
    const gear = root.querySelector('button[aria-label="Paramètres"], button[aria-label="Settings"]');
    if (!gear || !gear.parentElement) return;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.setAttribute("aria-label", "Thème clair/sombre");
    btn.setAttribute("data-action", "theme");
    btn.className = gear.className;
    btn.innerHTML = '<span class="material-symbols-outlined text-xl">contrast</span>';
    gear.parentElement.insertBefore(btn, gear);
  }

  // Injecte un bouton « Capteurs » dans la TopAppBar (sauf sur la vue capteurs).
  function ensureSensorsButton(root, name) {
    if (name === "capteurs" || root.querySelector('[data-route="capteurs"]')) return;
    const gear = root.querySelector('button[aria-label="Paramètres"], button[aria-label="Settings"]');
    if (!gear || !gear.parentElement) return;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.setAttribute("aria-label", "Capteurs");
    btn.setAttribute("data-route", "capteurs");
    btn.className = gear.className + " cursor-pointer";
    btn.innerHTML = '<span class="material-symbols-outlined text-xl">sensors</span>';
    gear.parentElement.insertBefore(btn, gear);
  }

  function afterRender(name) {
    const root = viewEl;

    // Logo / marque -> Hub
    const brand = Array.from(root.querySelectorAll("header span, header h1"))
      .find((n) => /nsdeck/i.test(n.textContent) && n.children.length === 0);
    // Les maquettes hub/pcap/console/scanner ont copié « NSDeck Wireshark Lite »
    // dans le titre de marque : on normalise à « NSDeck » (le sous-titre de page
    // est affiché à part). Sans effet sur Wireshark où la marque vaut déjà « NSDeck ».
    if (brand && /wireshark\s*lite/i.test(brand.textContent)) brand.textContent = "NSDeck";
    if (brand && name !== "hub") {
      const cluster = brand.closest("div") || brand;
      tag(cluster, "hub");
    }

    // Engrenage Parametres -> Gestionnaire PCAP
    root.querySelectorAll('button[aria-label="Paramètres"], button[aria-label="Settings"]')
      .forEach((g) => { if (name !== "pcap") tag(g, "pcap"); });

    ensureThemeButton(root);
    ensureSensorsButton(root, name);

    // Specifiques par vue
    if (name === "hub") {
      const map = { "1": "wireshark", "2": "scanner", "3": "pcap" };
      root.querySelectorAll("[data-tile]").forEach((t) => tag(t, map[t.getAttribute("data-tile")] || "hub"));
    }
    if (name === "scanner") wireScanner(root);
    if (name === "wireshark") wireWireshark(root);
    if (name === "pcap") wirePcap(root);
    if (name === "inspecteur") wireInspecteur(root);
    if (name === "console") wireConsole(root);
    if (name === "capteurs") wireCapteurs(root);

    // Toggles cosmetiques (etat actif visuel, pas de navigation)
    wireActiveGroup(root, ".filter-pill");
    wireActiveGroup(root, ".target-tab, [data-tab]");

    // Chrome commun : horloge vivante, batterie reelle, interface, stockage.
    wireChrome(root, name);
    updateBackButton(name);
  }

  // Bascule Decode/Hex de l'Inspecteur : affiche/masque les deux panneaux.
  function wireSegmented(root, labelA, labelB) {
    const btns = Array.from(root.querySelectorAll("button, [role=button]"));
    const a = btns.find((b) => b.textContent.trim() === labelA);
    const b = btns.find((b) => b.textContent.trim() === labelB);
    if (!a || !b) return;
    const panels = root.querySelectorAll("[data-panel='decoded'], [data-panel='hex']");
    a.addEventListener("click", () => setSeg(a, b, root, "decoded", panels));
    b.addEventListener("click", () => setSeg(b, a, root, "hex", panels));
  }
  function setSeg(on, off, root, which, panels) {
    on.classList.add("ring-2", "ring-primary", "text-primary", "bg-surface-container-high");
    off.classList.remove("ring-2", "ring-primary", "text-primary", "bg-surface-container-high");
    if (panels && panels.length) {
      panels.forEach((p) => p.classList.toggle("hidden", p.getAttribute("data-panel") !== which));
    }
  }

  // Un seul element actif dans un groupe (anneau cyan).
  function wireActiveGroup(root, selector) {
    const items = root.querySelectorAll(selector);
    items.forEach((it) => it.addEventListener("click", () => {
      items.forEach((o) => o.classList.remove("ring-2", "ring-primary", "cyan-halo", "text-primary"));
      it.classList.add("ring-2", "ring-primary", "text-primary");
    }));
  }

  // ---- Cockpit Capteurs (centrale inertielle ICM-40607 via IIO) ----
  const CAP_HZ = 20;
  const GYRO_SPAN = 10;   // rad/s pleine echelle d'affichage (barre)
  const ACC_SPAN = 20;    // m/s^2 pleine echelle d'affichage (barre)
  let capUnlisten = null;     // Promise<fn> des ecouteurs d'evenements
  let capStreaming = false;

  function capMsg(root, text, tone) {
    const el = root.querySelector("#cap-msg");
    if (!el) return;
    el.textContent = text;
    el.classList.remove("hidden");
    el.classList.remove("text-primary", "text-secondary", "text-on-surface-variant");
    el.classList.add(tone === "ok" ? "text-primary" : tone === "err" ? "text-secondary" : "text-on-surface-variant");
  }

  function setThumb(root, axis, value, span) {
    const row = root.querySelector(`.axis-row[data-axis="${axis}"]`);
    if (!row) return;
    const thumb = row.querySelector(".axis-thumb");
    const val = row.querySelector(".axis-val");
    const frac = Math.max(-1, Math.min(1, value / span));
    if (thumb) thumb.style.left = `${50 + frac * 50}%`;
    if (val) val.textContent = value.toFixed(3);
  }

  function renderReading(root, r) {
    setThumb(root, "gyro-x", r.gyro_x, GYRO_SPAN);
    setThumb(root, "gyro-y", r.gyro_y, GYRO_SPAN);
    setThumb(root, "gyro-z", r.gyro_z, GYRO_SPAN);
    setThumb(root, "accel-x", r.accel_x, ACC_SPAN);
    setThumb(root, "accel-y", r.accel_y, ACC_SPAN);
    setThumb(root, "accel-z", r.accel_z, ACC_SPAN);
    const rate = root.querySelector("#cap-rate");
    if (rate && r.sampling_rate) rate.textContent = Math.round(r.sampling_rate);

    // Orientation / niveau estimes depuis la gravite.
    const g = 9.80665;
    const roll = Math.atan2(r.accel_x, r.accel_z) * 180 / Math.PI;
    const pitch = Math.atan2(r.accel_y, r.accel_z) * 180 / Math.PI;
    const pr = root.querySelector("#pitch"), rl = root.querySelector("#roll");
    if (pr) pr.textContent = `${pitch.toFixed(0)}°`;
    if (rl) rl.textContent = `${roll.toFixed(0)}°`;
    const dot = root.querySelector("#level-dot");
    if (dot) {
      const dx = Math.max(-1, Math.min(1, r.accel_x / g)) * 44;
      const dy = Math.max(-1, Math.min(1, r.accel_y / g)) * 44;
      dot.style.transform = `translate(calc(-50% + ${dx}px), calc(-50% + ${dy}px))`;
    }
    const ori = root.querySelector("#orientation");
    if (ori) ori.textContent = Math.abs(r.accel_x) > Math.abs(r.accel_y) ? "Portrait" : "Paysage";
  }

  function badge(el, loaded) {
    if (!el) return;
    el.textContent = loaded ? "chargé" : "absent";
    el.classList.remove("bg-surface-container-highest", "text-on-surface-variant", "bg-tertiary-container/20", "text-tertiary");
    if (loaded) { el.classList.add("bg-tertiary-container/20", "text-tertiary"); }
    else { el.classList.add("bg-surface-container-highest", "text-on-surface-variant"); }
  }

  async function loadSystemInfo(root) {
    try {
      const info = await invoke("system_info");
      const temp = root.querySelector("#soc-temp");
      if (temp) temp.textContent = info.soc_temp_c != null ? info.soc_temp_c.toFixed(1) : "—";
      const mods = info.modules || [];
      const find = (n) => mods.find((m) => m.name === n);
      badge(root.querySelector("#mod-icm"), !!(find("inv_icm42600") || {}).loaded);
      badge(root.querySelector("#mod-hid"), !!(find("hid_nintendo") || {}).loaded);
      const box = root.querySelector("#joycons");
      const jc = info.joycons || [];
      if (box) {
        box.innerHTML = jc.length
          ? jc.map((d) => `<div class="flex items-center justify-between">
              <span class="font-body-md text-body-md text-on-surface">${escapeHtml(d.name)}</span>
              <span class="flex items-center gap-2">
                <span class="px-2 py-0.5 rounded bg-surface-container-highest font-label-sm text-label-sm text-on-surface-variant">${d.side}</span>
                <span class="material-symbols-outlined text-lg ${d.rumble ?"text-tertiary" : "text-on-surface-variant/40"}">vibration</span>
              </span></div>`).join("")
          : '<p class="font-body-md text-body-md text-on-surface-variant">Aucune détectée</p>';
      }
    } catch (e) {
      // Hors Tauri (apercu navigateur) : on laisse les tirets.
    }
  }

  function setStreamUi(root, on) {
    capStreaming = on;
    const btn = root.querySelector("#btn-stream");
    const label = root.querySelector("#btn-stream-label");
    const icon = btn && btn.querySelector(".material-symbols-outlined");
    const dot = root.querySelector("#cap-dot");
    if (label) label.textContent = on ? "Arrêter le flux" : "Démarrer le flux";
    if (icon) icon.textContent = on ? "stop" : "play_arrow";
    if (dot) { dot.classList.toggle("bg-tertiary", on); dot.classList.toggle("animate-pulse", on); dot.classList.toggle("bg-on-surface-variant/40", !on); }
    capMsg(root, on ? "Flux en cours" : "Flux à l'arrêt", on ? "ok" : "idle");
  }

  async function startStream(root) {
    try {
      if (!capUnlisten) {
        capUnlisten = Promise.all([
          listen("nsdeck-iio", (ev) => renderReading(root, ev.payload)),
          listen("nsdeck-iio-error", (ev) => { capMsg(root, `Erreur capteur : ${ev.payload}`, "err"); setStreamUi(root, false); }),
        ]);
      }
      await invoke("iio_start", { hz: CAP_HZ });
      setStreamUi(root, true);
    } catch (e) {
      capMsg(root, `Démarrage impossible : ${e}`, "err");
    }
  }

  async function stopStream(root) {
    try { await invoke("iio_stop"); } catch (_) {}
    if (root) setStreamUi(root, false);
  }

  function wireCapteurs(root) {
    loadSystemInfo(root);
    setStreamUi(root, false);
    const stream = root.querySelector("#btn-stream");
    if (stream) stream.addEventListener("click", () => (capStreaming ? stopStream(root) : startStream(root)));
    const cal = root.querySelector("#btn-cal");
    if (cal) cal.addEventListener("click", async () => {
      capMsg(root, "Calibration… posez la console immobile et à plat (~2 s)", "idle");
      try { await invoke("iio_calibrate"); capMsg(root, "Calibration enregistrée.", "ok"); }
      catch (e) { capMsg(root, `Calibration : ${e}`, "err"); }
    });
    const rumble = root.querySelector("#btn-rumble");
    if (rumble) rumble.addEventListener("click", async () => {
      try { const r = await invoke("rumble_test"); capMsg(root, `Vibration : ${(r.devices || []).join(", ") || "OK"}`, "ok"); }
      catch (e) { capMsg(root, `Vibration : ${e}`, "err"); }
    });
  }

  // Appele avant de changer de vue : coupe les flux et les ecouteurs.
  function onLeave(name) {
    if (name === "capteurs") {
      stopStream(null);
      if (capUnlisten) {
        capUnlisten.then((fns) => fns.forEach((f) => { try { f(); } catch (_) {} }));
        capUnlisten = null;
      }
      capStreaming = false;
    }
    if (name === "wireshark") {
      if (wifi.capture) {
        wifi.lastFile = wifi.capture.file;
        invoke("capture_stop").catch(() => {});
        invoke("monitor_off").catch(() => {});
        wifi.capture = null;
      }
      unlistenAll(wifi.unlisten); wifi.unlisten = null;
    }
    if (name === "console") {
      if (wifi.deauthOn || wifi.handshakeOn) {
        invoke("deauth_stop").catch(() => {});
        invoke("capture_stop").catch(() => {});
        invoke("monitor_off").catch(() => {});
      }
      wifi.deauthOn = false; wifi.handshakeOn = false;
      unlistenAll(wifi.deauthUnlisten); wifi.deauthUnlisten = null;
      unlistenAll(wifi.capConsole); wifi.capConsole = null;
    }
    if (name === "scanner") {
      // F8 — ne pas laisser une session GATT (lien ACL) ouverte en quittant la vue.
      if (wifi.gattAddress) {
        invoke("gatt_disconnect", { address: wifi.gattAddress }).catch(() => {});
        wifi.gattAddress = null;
      }
      unlistenAll(wifi.gattUnlisten); wifi.gattUnlisten = null;
    }
  }

  function unlistenAll(p) {
    if (!p) return;
    p.then((f) => { (Array.isArray(f) ? f : [f]).forEach((fn) => { try { fn(); } catch (_) {} }); }).catch(() => {});
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  // ======================================================================
  //  Chrome commun (en-tetes) : horloge reelle, batterie reelle, interface,
  //  stockage. Remplace les valeurs mock des maquettes (14:22, 87%, wlan0mon).
  // ======================================================================
  let clockTimer = null;

  function fmtClock() {
    const d = new Date();
    return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
  }

  function fmtBytes(n) {
    if (!n || n < 0) return "0 o";
    const u = ["o", "Ko", "Mo", "Go", "To"];
    let i = 0, v = n;
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return `${v.toFixed(v < 10 && i > 0 ? 1 : 0)} ${u[i]}`;
  }

  // <span> texte voisin immediat d'une icone material donnee (ex. l'heure a cote
  // de l'icone "schedule", le pourcentage a cote de "battery_*").
  function iconValueSpans(root, pred) {
    return Array.from(root.querySelectorAll(".material-symbols-outlined"))
      .filter((i) => pred(i.textContent.trim()))
      .map((i) => ({ icon: i, span: i.nextElementSibling }));
  }

  function paintClock(root) {
    iconValueSpans(root, (t) => t === "schedule").forEach(({ span }) => {
      if (span && span.tagName === "SPAN" && span.children.length === 0) span.textContent = fmtClock();
    });
  }

  function batteryIcon(p) {
    if (p == null) return "battery_unknown";
    if (p >= 95) return "battery_full";
    if (p >= 80) return "battery_6_bar";
    if (p >= 65) return "battery_5_bar";
    if (p >= 50) return "battery_4_bar";
    if (p >= 35) return "battery_3_bar";
    if (p >= 20) return "battery_2_bar";
    if (p >= 8) return "battery_1_bar";
    return "battery_alert";
  }

  function paintBattery(root, st) {
    iconValueSpans(root, (t) => /^battery_/.test(t)).forEach(({ icon, span }) => {
      icon.textContent = batteryIcon(st.battery_percent);
      if (span && span.tagName === "SPAN" && /%/.test(span.textContent)) {
        span.textContent = st.battery_percent != null ? `${st.battery_percent}%` : "—";
      }
    });
  }

  // Remplace tout libelle d'interface mock "wlan0mon" par l'interface reelle.
  function paintIface(root) {
    Array.from(root.querySelectorAll("span")).forEach((s) => {
      if (s.children.length === 0 && s.textContent.trim() === "wlan0mon") s.textContent = "wlp1s0";
    });
  }

  // Ligne d'etat du Hub : interface + etat moniteur + espace libre (reels).
  function paintHubStatus(root, st) {
    const line = Array.from(root.querySelectorAll("span"))
      .find((s) => s.children.length === 0 && /libres|wlan0mon actif/i.test(s.textContent));
    if (!line) return;
    const mon = st.monitor_channel ? `moniteur CH ${st.monitor_channel}` : "prêt";
    line.textContent = `${st.iface} ${mon} • ${fmtBytes(st.free_bytes)} libres`;
  }

  // Met a jour tout libelle d'espace disque mock ("SD: X Go libres").
  function paintStorage(root, st) {
    Array.from(root.querySelectorAll("span, p")).forEach((s) => {
      if (s.children.length === 0 && /\blibres\b/i.test(s.textContent) && /\b(SD|Go|Mo|To)\b/.test(s.textContent)) {
        s.textContent = `SD: ${fmtBytes(st.free_bytes)} libres`;
      }
    });
  }

  async function wireChrome(root, name) {
    paintIface(root);
    paintClock(root);
    if (!clockTimer) clockTimer = setInterval(() => paintClock(viewEl), 30000);
    try {
      const st = await invoke("system_status");
      paintBattery(root, st);
      if (name === "hub") {
        paintHubStatus(root, st);
        invoke("list_captures").then((f) => paintHubPcapCount(root, (f || []).length)).catch(() => {});
      } else {
        paintStorage(root, st);
      }
    } catch (_) { /* hors Tauri : on laisse la maquette */ }
  }

  // ---------- Gestionnaire PCAP (liste reelle des captures) ----------
  async function wirePcap(root) {
    const list = root.querySelector("#capture-list");
    if (!list) return;
    const tplRow = list.firstElementChild;
    const rowTemplate = tplRow ? tplRow.cloneNode(true) : null;
    const summary = Array.from(root.querySelectorAll("p"))
      .find((p) => /fichiers?\s*•/i.test(p.textContent));

    async function populate() {
      let files = [];
      try { files = await invoke("list_captures"); } catch (_) { return; }
      list.innerHTML = "";
      if (!files.length) {
        list.innerHTML = '<div class="p-6 rounded-xl bg-surface-container-high text-on-surface-variant font-data-md text-data-md">Aucune capture enregistrée. Lancez une capture depuis Wireshark Lite ou le bouton « Capturer BLE » ci-dessus.</div>';
      } else if (rowTemplate) {
        files.forEach((f) => list.appendChild(buildPcapRow(rowTemplate, f, populate)));
      }
      if (summary) {
        const used = files.reduce((a, f) => a + f.size, 0);
        summary.textContent = `${files.length} fichier${files.length > 1 ? "s" : ""} • ${fmtBytes(used)} utilisés`;
      }
    }
    ensureBtCaptureButton(root, populate);
    await populate();
    wireSettings(root);
  }

  // Injecte (une fois) un bouton de capture BLE : bt_capture écrit un bt_<epoch>.btsnoop
  // dans le dossier des captures, qui apparaît ensuite dans la liste (→ Ouvrir → Inspecteur).
  function ensureBtCaptureButton(root, refresh) {
    const list = root.querySelector("#capture-list");
    if (!list || !list.parentElement || root.querySelector("#btn-bt-capture")) return;
    const btn = document.createElement("button");
    btn.id = "btn-bt-capture";
    btn.type = "button";
    btn.className = "min-h-[52px] w-full rounded-xl bg-primary-container text-on-primary-container font-label-lg text-label-lg flex items-center justify-center gap-2 transition-all active:scale-[0.98] mb-2";
    btn.innerHTML = '<span class="material-symbols-outlined">bluetooth_searching</span><span class="bt-cap-label">Capturer BLE (15 s)</span>';
    list.parentElement.insertBefore(btn, list);
    btn.addEventListener("click", async () => {
      const label = btn.querySelector(".bt-cap-label");
      btn.disabled = true; btn.classList.add("opacity-60", "pointer-events-none");
      if (label) label.textContent = "Capture BLE… (15 s)";
      try {
        const f = await invoke("bt_capture", { secs: 15 });
        toast(`Capture BLE enregistrée : ${f && f.name ? f.name : "ok"}`);
        await refresh();
      } catch (e) {
        toast(`Capture BLE impossible : ${e}`);
      } finally {
        btn.disabled = false; btn.classList.remove("opacity-60", "pointer-events-none");
        if (label) label.textContent = "Capturer BLE (15 s)";
      }
    });
  }

  // F3 — rappel persistant (pas un toast, trop court-vécu) de la commande de crack,
  // inséré sous la carte après un export réussi ; copiable en un clic.
  function showCrackHint(row, outName) {
    row.querySelectorAll(".crack-hint").forEach((el) => el.remove());
    const cmd = `hashcat -m 22000 ${outName} wordlist.txt`;
    const hint = document.createElement("div");
    hint.className = "crack-hint mt-2 rounded-lg bg-surface-container-lowest px-3 py-2 flex items-center justify-between gap-2";
    hint.innerHTML =
      `<code class="font-data-sm text-data-sm text-secondary truncate">${escapeHtml(cmd)}</code>` +
      '<button type="button" class="shrink-0 min-h-[36px] px-2.5 rounded-lg bg-surface-container text-on-surface font-label-sm text-label-sm">Copier</button>';
    hint.querySelector("button")?.addEventListener("click", () => {
      navigator.clipboard?.writeText(cmd).then(() => toast("Commande copiée.")).catch(() => {});
    });
    row.appendChild(hint);
  }

  // F4 (passif) — liste des appareils ayant sondé (SA) et le SSID recherché s'il n'est pas
  // wildcard. Retourne l'élément inséré, pour permettre de le retirer (bascule du bouton).
  function renderProbesPanel(row, sightings) {
    const panel = document.createElement("div");
    panel.className = "probes-panel mt-2 rounded-lg bg-surface-container-lowest p-2 flex flex-col gap-1 max-h-48 overflow-y-auto";
    if (!sightings || !sightings.length) {
      panel.innerHTML = '<div class="font-data-sm text-data-sm text-on-surface-variant px-1">Aucune probe-request dans cette capture.</div>';
    } else {
      sightings
        .slice()
        .sort((a, b) => b.count - a.count)
        .forEach((s) => {
          const line = document.createElement("div");
          line.className = "flex items-center justify-between gap-2 px-1 py-0.5";
          const ssid = s.ssid
            ? `<span class="text-secondary">${escapeHtml(s.ssid)}</span> <span class="text-on-surface-variant">(PNL)</span>`
            : '<span class="text-on-surface-variant">wildcard</span>';
          line.innerHTML =
            `<span class="font-data-sm text-data-sm text-on-surface">${escapeHtml(s.station)}</span>` +
            `<span class="font-data-sm text-data-sm">${ssid}</span>` +
            `<span class="font-data-sm text-data-sm text-on-surface-variant">${s.count}×</span>`;
          panel.appendChild(line);
        });
    }
    row.appendChild(panel);
    return panel;
  }

  // F5 (passif) — AP avec WPS détecté : BSSID, canal, verrouillage, fabricant/modèle.
  function renderWpsPanel(row, targets) {
    const panel = document.createElement("div");
    panel.className = "wps-panel mt-2 rounded-lg bg-surface-container-lowest p-2 flex flex-col gap-1 max-h-48 overflow-y-auto";
    if (!targets || !targets.length) {
      panel.innerHTML = '<div class="font-data-sm text-data-sm text-on-surface-variant px-1">Aucun AP WPS détecté dans cette capture.</div>';
    } else {
      targets.forEach((t) => {
        const line = document.createElement("div");
        line.className = "flex items-center justify-between gap-2 px-1 py-0.5";
        const model = [t.manufacturer, t.model_name].filter(Boolean).join(" ");
        line.innerHTML =
          `<span class="font-data-sm text-data-sm text-on-surface truncate">${escapeHtml(t.essid || t.bssid)} <span class="text-on-surface-variant">ch${t.channel}</span></span>` +
          `<span class="font-data-sm text-data-sm text-on-surface-variant truncate">${escapeHtml(model)}</span>` +
          (t.locked
            ? '<span class="px-2 py-0.5 rounded-full bg-error-container/20 text-error font-data-sm text-data-sm shrink-0">verrouillé</span>'
            : '<span class="px-2 py-0.5 rounded-full bg-tertiary-container/20 text-tertiary font-data-sm text-data-sm shrink-0">ouvert</span>');
        panel.appendChild(line);
      });
    }
    row.appendChild(panel);
    return panel;
  }

  function buildPcapRow(tpl, f, onDeleted) {
    const row = tpl.cloneNode(true);
    // Le 1er gabarit porte le halo "selectionne" : on le retire pour les clones.
    row.classList.remove("ring-2", "ring-primary-container", "horizon-halo");
    const nameEl = row.querySelector(".font-data-lg");
    if (nameEl) nameEl.textContent = f.name;
    const badge = nameEl && nameEl.nextElementSibling;
    if (badge && badge.tagName === "SPAN" && badge.children.length === 0) badge.textContent = f.kind;
    // F2 — badge handshake WPA (4-way), seulement pertinent sur une capture 802.11/EAPOL.
    if (badge && badge.parentElement && (f.kind === "802.11" || f.kind === "EAPOL")) {
      const hsBadge = document.createElement("span");
      hsBadge.className = "px-2 py-0.5 rounded-full bg-surface-container text-on-surface-variant font-data-sm text-data-sm hidden";
      hsBadge.textContent = "⏳ handshake";
      badge.parentElement.insertBefore(hsBadge, badge.nextSibling);
      invoke("handshake_check", { file: f.path }).then((statuses) => {
        if (!statuses || !statuses.length) { hsBadge.remove(); return; }
        const complete = statuses.some((s) => s.complete);
        hsBadge.textContent = complete ? "✅ handshake" : "⏳ handshake partiel";
        hsBadge.className = complete
          ? "px-2 py-0.5 rounded-full bg-tertiary-container/20 text-tertiary font-data-sm text-data-sm"
          : "px-2 py-0.5 rounded-full bg-surface-container text-on-surface-variant font-data-sm text-data-sm";
      }).catch(() => hsBadge.remove());
    }
    // Ligne meta = frere suivant de la ligne du nom : [date, •, taille, •, trames].
    const meta = nameEl && nameEl.parentElement && nameEl.parentElement.nextElementSibling;
    if (meta) {
      const sp = Array.from(meta.children);
      if (sp[0]) sp[0].textContent = f.modified
        ? new Date(f.modified * 1000).toLocaleString("fr-FR", { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" })
        : "—";
      if (sp[2]) sp[2].textContent = fmtBytes(f.size);
      // Nombre de trames non fourni par le back-end : on retire "• N trames".
      if (sp[4]) sp[4].remove();
      if (sp[3]) sp[3].remove();
    }
    const open = byText(row, "button", "Ouvrir")[0];
    if (open) open.addEventListener("click", () => openCapture(f));
    const del = row.querySelector('button[aria-label="Supprimer"]');
    if (del) {
      del.addEventListener("click", async () => {
        if (!window.confirm(`Supprimer « ${f.name} » ? Cette action est définitive.`)) return;
        del.disabled = true;
        try {
          await invoke("delete_capture", { name: f.name });
          toast(`Capture supprimée : ${f.name}`);
          if (onDeleted) await onDeleted();
        } catch (error) {
          del.disabled = false;
          toast(`Suppression impossible : ${error}`);
        }
      });
    }
    // F3 — export « crack handoff » (.22000, hashcat -m 22000). Seules les captures
    // Wi-Fi/EAPOL ont un sens à exporter (pas BLE/btsnoop) : .pcap/.pcapng uniquement.
    const exportBtn = row.querySelector('button[aria-label="Exporter"]');
    if (exportBtn && /\.(pcap|pcapng)$/i.test(f.name || "")) {
      exportBtn.addEventListener("click", async () => {
        exportBtn.disabled = true;
        try {
          const res = await invoke("export_22000", { path: f.path });
          const outName = res.out_path.split("/").pop();
          if (!res.total_count) {
            toast(`Export : aucun hash PMKID/EAPOL trouvé dans « ${f.name} ».`);
          } else {
            toast(`Export : ${res.pmkid_count} PMKID + ${res.eapol_count} EAPOL → ${outName}`);
            showCrackHint(row, outName);
          }
        } catch (error) {
          toast(`Export impossible : ${error}`);
        } finally {
          exportBtn.disabled = false;
        }
      });

      // F4 (volet passif) — récolte de probe-requests (appareils à proximité + SSID
      // recherchés). Purement passif : relit la capture, aucune émission radio.
      const probesBtn = document.createElement("button");
      probesBtn.type = "button";
      probesBtn.className = "min-h-[48px] min-w-[48px] px-3 rounded-lg bg-surface-container text-on-surface font-label-md text-label-md flex items-center justify-center gap-1 transition-all active:scale-95";
      probesBtn.innerHTML = '<span class="material-symbols-outlined text-[18px]">wifi_find</span><span class="hidden sm:inline">Probes</span>';
      exportBtn.insertAdjacentElement("afterend", probesBtn);

      let probesPanel = null;
      probesBtn.addEventListener("click", async () => {
        if (probesPanel) { probesPanel.remove(); probesPanel = null; return; }
        probesBtn.disabled = true;
        try {
          const sightings = await invoke("probe_harvest", { file: f.path });
          probesPanel = renderProbesPanel(row, sightings);
        } catch (error) {
          toast(`Probes impossible : ${error}`);
        } finally {
          probesBtn.disabled = false;
        }
      });

      // F5 (volet passif) — détection WPS via wash (relecture offline, aucune émission ;
      // le brute-force Pixie-Dust/PIN reste hors périmètre tant que l'injection standard
      // n'est pas validée sur ce nexmon, cf. jalon0-validation.md).
      const wpsBtn = document.createElement("button");
      wpsBtn.type = "button";
      wpsBtn.className = "min-h-[48px] min-w-[48px] px-3 rounded-lg bg-surface-container text-on-surface font-label-md text-label-md flex items-center justify-center gap-1 transition-all active:scale-95";
      wpsBtn.innerHTML = '<span class="material-symbols-outlined text-[18px]">lock_open</span><span class="hidden sm:inline">WPS</span>';
      probesBtn.insertAdjacentElement("afterend", wpsBtn);

      let wpsPanel = null;
      wpsBtn.addEventListener("click", async () => {
        if (wpsPanel) { wpsPanel.remove(); wpsPanel = null; return; }
        wpsBtn.disabled = true;
        try {
          const targets = await invoke("wps_scan", { file: f.path });
          wpsPanel = renderWpsPanel(row, targets);
        } catch (error) {
          toast(`Détection WPS impossible : ${error}`);
        } finally {
          wpsBtn.disabled = false;
        }
      });
    } else if (exportBtn) {
      exportBtn.disabled = true;
      exportBtn.classList.add("opacity-40");
      exportBtn.title = "Export .22000 réservé aux captures Wi-Fi (.pcap/.pcapng)";
    }
    return row;
  }

  function openCapture(f) {
    wifi.lastFile = f.path;
    wifi.packets = [];
    wifi.selected = { no: 1, proto: f.kind || "802.11" };
    navigate("inspecteur");
  }

  // Compteur réel de captures sur la tuile PCAP du Hub.
  function paintHubPcapCount(root, n) {
    Array.from(root.querySelectorAll("span, p")).forEach((el) => {
      if (el.children.length !== 0) return;
      if (/^\s*\d+\s*PCAP\s*$/.test(el.textContent)) el.textContent = `${n} PCAP`;
      else if (/fichiers?\s*PCAP/i.test(el.textContent)) el.textContent = `${n} fichier${n > 1 ? "s" : ""} PCAP • Paramètres Switch`;
    });
  }

  // ---------- Panneau Réglages (dans la vue PCAP) : contrôles réels ----------
  function activatePill(on, off, activeCls) {
    if (on) { on.classList.add(...activeCls); on.classList.remove("text-on-surface-variant"); }
    if (off) { off.classList.remove(...activeCls); off.classList.add("text-on-surface-variant"); }
  }

  function setSwitchUi(btn, on) {
    if (!btn) return;
    btn.setAttribute("aria-checked", on ? "true" : "false");
    btn.classList.toggle("bg-primary-container", on);
    btn.classList.toggle("justify-end", on);
    btn.classList.toggle("bg-surface-container-lowest", !on);
    btn.classList.toggle("justify-start", !on);
  }

  async function wireSettings(root) {
    // Thème (Sombre / Clair) — branché sur le thème réel.
    const dark = byText(root, "button", "Sombre")[0];
    const light = byText(root, "button", "Clair")[0];
    const pill = ["bg-primary-container", "text-on-primary-container"];
    const syncTheme = () => {
      const isDark = document.documentElement.classList.contains("dark");
      if (isDark) activatePill(dark, light, pill); else activatePill(light, dark, pill);
    };
    if (dark) dark.addEventListener("click", () => { applyTheme("dark"); syncTheme(); });
    if (light) light.addEventListener("click", () => { applyTheme("light"); syncTheme(); });
    syncTheme();

    // Canal par défaut — fixe wifi.channel (utilisé par la capture Wireshark).
    const chBtns = Array.from(root.querySelectorAll(".ch-btn"));
    const chDisplay = root.querySelector("#channel-display");
    const onCls = ["bg-primary-container", "text-on-primary-container", "horizon-halo"];
    const offCls = ["bg-surface-container-high", "text-on-surface-variant"];
    chBtns.forEach((b) => b.addEventListener("click", () => {
      chBtns.forEach((x) => { x.classList.remove(...onCls); x.classList.add(...offCls); });
      b.classList.remove(...offCls); b.classList.add(...onCls);
      const label = b.getAttribute("data-ch") || "";
      if (chDisplay) chDisplay.textContent = label;
      const m = label.match(/Canal\s+(\d+)/);
      if (m) { wifi.channel = parseInt(m[1], 10); wifi.hop = false; }
      else { wifi.hop = true; toast("Channel hopping armé — démarre avec une capture Wireshark"); }
    }));

    // Toggle moniteur + luminosité : reflètent l'état matériel réel.
    const monBtn = root.querySelector("#monitor-toggle");
    const monSub = monBtn && monBtn.closest("div.flex.items-center.justify-between");
    const monSubSpan = monSub && monSub.querySelector(".text-tertiary");
    const slider = root.querySelector("#brightness-slider");
    const bval = root.querySelector("#brightness-val");
    if (slider) { slider.disabled = true; slider.classList.add("opacity-60", "cursor-not-allowed"); slider.title = "Réglage non disponible (rétroéclairage root)"; }
    try {
      const st = await invoke("system_status");
      const monOn = !!st.monitor_channel;
      setSwitchUi(monBtn, monOn);
      if (monSubSpan) monSubSpan.textContent = monOn ? `Actif • CH ${st.monitor_channel}` : "Inactif — s'active en capture";
      if (st.brightness_percent != null) {
        if (bval) bval.textContent = `${st.brightness_percent}%`;
        if (slider) slider.value = String(st.brightness_percent);
      }
    } catch (_) { /* hors Tauri */ }
    if (monBtn) monBtn.addEventListener("click", async () => {
      const on = monBtn.getAttribute("aria-checked") === "true";
      if (on) {
        try { await invoke("monitor_off"); } catch (_) {}
        setSwitchUi(monBtn, false);
        if (monSubSpan) monSubSpan.textContent = "Inactif — s'active en capture";
        toast("Mode moniteur désactivé (interface rendue en managed)");
      } else {
        toast("Le moniteur s'active lors d'une capture ou d'une attaque");
      }
    });

    // Rotation auto (accéléromètre IMU) — reflète et pilote l'état réel.
    const rotBtn = root.querySelector("#rotate-toggle");
    setSwitchUi(rotBtn, autorotateEnabled());
    if (rotBtn) rotBtn.addEventListener("click", () => {
      const on = rotBtn.getAttribute("aria-checked") === "true";
      setAutorotate(!on);
      setSwitchUi(rotBtn, !on);
      toast(!on ? "Rotation auto activée" : "Rotation auto désactivée — orientation figée");
      if (on) applyRotation(0);
    });
  }

  // ======================================================================
  //  Wi-Fi : Scanner · Wireshark Lite · Inspecteur · Console d'attaque
  //  Données réelles via le back-end (nexmon moniteur + injection, tshark).
  // ======================================================================
  const wifi = {
    target: null,       // réseau ciblé {ssid,bssid,channel,rssi,security,band}
    channel: 6,         // canal courant pour la capture Wireshark
    scanTab: "wifi",
    capture: null,      // {interface, channel, file} capture en cours
    lastFile: null,     // dernier pcapng (pour l'inspecteur)
    packets: [],        // résumés capturés (navigation inspecteur)
    selected: null,     // paquet sélectionné
    filter: "ALL",
    unlisten: null,     // écouteurs capture Wireshark
    deauthUnlisten: null,
    capConsole: null,   // écouteurs capture côté Console (handshake)
    deauthOn: false,
    handshakeOn: false,
    deauthClient: null, // MAC du client vise par un deauth cible (sinon broadcast)
    hop: false,         // channel hopping arme/actif pour la capture Wireshark
    pendingAction: null, // action pre-armee depuis la card Scanner (deauth|handshake|clients)
    clients: [],        // stations associees a la cible (dernier scan)
    clientsUnlisten: null,
    sent: 0,
    eapol: 0,
    gattAddress: null,   // F8 — adresse de la session GATT actuellement ouverte (une à la fois)
    gattUnlisten: null,  // écouteur nsdeck-gatt-notify
  };

  const CHAN_LIST = [1, 6, 11, 36, 44, 149];
  function chanFreq(ch) { return ch === 14 ? 2484 : ch <= 14 ? 2407 + 5 * ch : 5000 + 5 * ch; }

  // Toast flottant global (toutes vues).
  let toastTimer = null;
  function toast(msg) {
    let t = document.getElementById("ns-toast");
    if (!t) {
      t = document.createElement("div");
      t.id = "ns-toast";
      t.className = "fixed bottom-24 left-1/2 -translate-x-1/2 z-[60] px-5 py-3 rounded-full bg-surface-container-highest text-on-surface font-label-md text-label-md ring-2 ring-primary-container shadow-lg transition-opacity duration-200";
      document.body.appendChild(t);
    }
    t.textContent = msg;
    t.style.opacity = "1";
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { t.style.opacity = "0"; }, 2600);
  }

  // ---------- Scanner ----------
  function wireScanner(root) {
    const grid = root.querySelector("#targets-grid");
    const count = root.querySelector("#target-count");
    const toggle = root.querySelector("#scan-toggle-btn");
    if (!grid) return;
    const tpl = grid.querySelector(".target-card[data-category='wifi']");
    if (!tpl) return;
    const template = tpl.cloneNode(true);

    const tabs = Array.from(root.querySelectorAll(".tab-btn"));
    function setActiveTab(name) {
      wifi.scanTab = name;
      tabs.forEach((x) => {
        const on = x.getAttribute("data-tab") === name;
        x.classList.toggle("ring-2", on);
        x.classList.toggle("ring-primary-container", on);
      });
    }
    tabs.forEach((t) => t.addEventListener("click", () => {
      const name = t.getAttribute("data-tab") || "wifi";
      setActiveTab(name);
      if (name === "bt") runBtScan();
      else if (name === "clients") {
        grid.innerHTML = '<div class="col-span-full p-6 text-on-surface-variant font-data-md">Les clients associés s\'énumèrent depuis une cible Wi-Fi : bouton « Clients » d\'une carte AP → Console.</div>';
      } else runScan();
    }));

    // Scan Wi-Fi 802.11 (iw).
    async function runScan() {
      setScanBusy(toggle, true);
      // Retire immediatement les cartes mock de la maquette pendant le scan.
      grid.innerHTML = '<div class="col-span-full p-6 text-on-surface-variant font-data-md animate-pulse">Scan en cours…</div>';
      try {
        const nets = await invoke("wifi_scan");
        renderNetworks(grid, template, nets);
        if (count) count.textContent = String(nets.length);
        applyScanFilter(root);
      } catch (e) {
        grid.innerHTML = `<div class="col-span-full p-6 text-on-surface-variant font-data-md">Scan impossible : ${escapeHtml(String(e))}</div>`;
      } finally {
        setScanBusy(toggle, false);
      }
    }

    // Découverte BLE (capture HCI btsnoop courte + décodage des rapports GAP).
    async function runBtScan() {
      setScanBusy(toggle, true);
      grid.innerHTML = '<div class="col-span-full p-6 text-on-surface-variant font-data-md animate-pulse">Découverte BLE en cours… (~6 s)</div>';
      try {
        const devices = await invoke("bt_scan", { secs: 6 });
        renderBleDevices(grid, devices);
        if (count) count.textContent = String(devices.length);
      } catch (e) {
        grid.innerHTML = `<div class="col-span-full p-6 text-on-surface-variant font-data-md">Scan BLE impossible : ${escapeHtml(String(e))}</div>`;
      } finally {
        setScanBusy(toggle, false);
      }
    }

    // Le bouton « Scan Actif » relance le scan de l'onglet courant.
    if (toggle) toggle.addEventListener("click", () => {
      if (wifi.scanTab === "bt") runBtScan();
      else if (wifi.scanTab !== "clients") runScan();
    });
    runScan();
  }

  // Rendu des appareils BLE découverts (BleDevice : address, name, rssi, addr_type, adv_type, packets).
  function renderBleDevices(grid, devices) {
    grid.innerHTML = "";
    if (!devices || !devices.length) {
      grid.innerHTML = '<div class="col-span-full p-6 text-on-surface-variant font-data-md">Aucun appareil BLE détecté.</div>';
      return;
    }
    devices.forEach((d) => {
      const name = d.name && d.name.trim() ? d.name : "(inconnu)";
      const rssi = d.rssi == null ? "—" : `${d.rssi} dBm`;
      const card = document.createElement("div");
      card.className = "target-card rounded-2xl bg-surface-container-high p-4 flex flex-col gap-3";
      card.setAttribute("data-category", "bt");
      card.innerHTML =
        '<div class="flex items-center gap-4">' +
          '<div class="w-12 h-12 rounded-full bg-surface-container grid place-items-center text-primary shrink-0"><span class="material-symbols-outlined">bluetooth</span></div>' +
          '<div class="flex-1 min-w-0">' +
            `<div class="font-label-lg text-label-lg text-on-surface truncate">${escapeHtml(name)}` +
            `<span class="ml-2 px-2 py-0.5 rounded-full bg-surface-container text-on-surface-variant font-data-sm text-data-sm align-middle">${escapeHtml(d.adv_type || "")}</span></div>` +
            `<div class="font-data-sm text-data-sm text-on-surface-variant truncate">${escapeHtml(d.address)}${d.addr_type ? " · " + escapeHtml(d.addr_type) : ""}</div>` +
          '</div>' +
          '<div class="text-right shrink-0 flex flex-col items-end gap-1">' +
            `<div class="font-data-md text-data-md text-on-surface">${escapeHtml(rssi)}</div>` +
            `<div class="font-data-sm text-data-sm text-on-surface-variant">${Number(d.packets) || 0} pkt</div>` +
            `<button type="button" class="bt-connect-btn mt-1 min-h-[48px] px-4 rounded-xl bg-primary-container text-on-primary-container font-label-md text-label-md" data-bt-address="${escapeHtml(d.address)}">Connecter</button>` +
            '<button type="button" class="bt-gatt-btn mt-1 min-h-[48px] px-4 rounded-xl bg-surface-container text-on-surface font-label-md text-label-md">Explorer GATT</button>' +
          '</div>' +
        '</div>' +
        // Panneau d'injection LMP, révélé après connexion (lien ACL actif).
        '<div class="bt-lmp-panel hidden rounded-xl bg-surface-container-lowest p-3 flex flex-col gap-2 ring-1 ring-error/40">' +
          '<div class="flex items-center gap-1.5 text-error font-label-sm text-label-sm"><span class="material-symbols-outlined" style="font-size:18px">warning</span>Injection LMP sur lien actif — peut planter la cible.</div>' +
          '<div class="flex flex-wrap items-center gap-2">' +
            '<input type="text" inputmode="numeric" class="bt-lmp-op min-h-[44px] w-28 px-3 rounded-lg bg-surface-container text-on-surface font-data-sm" placeholder="opcode 0-255" />' +
            '<input type="text" class="bt-lmp-data flex-1 min-w-[140px] min-h-[44px] px-3 rounded-lg bg-surface-container text-on-surface font-data-sm" placeholder="payload hex (2-30, pair)" />' +
            '<button type="button" class="bt-lmp-fire min-h-[44px] px-4 rounded-lg bg-error text-on-error font-label-md text-label-md">Injecter</button>' +
          '</div>' +
        '</div>' +
        // F8 — arbre GATT (Services ▸ Caractéristiques), révélé après connexion btleplug.
        '<div class="bt-gatt-panel hidden rounded-xl bg-surface-container-lowest p-3 flex flex-col gap-2">' +
          '<div class="bt-gatt-tree flex flex-col gap-2"></div>' +
        '</div>';

      // Connexion (démarrée par l'autre session) : révèle le panneau d'injection.
      const connectBtn = card.querySelector(".bt-connect-btn");
      const panel = card.querySelector(".bt-lmp-panel");
      connectBtn?.addEventListener("click", async () => {
        connectBtn.disabled = true;
        connectBtn.textContent = "Connexion…";
        try {
          await invoke("bt_connect", { address: d.address });
          toast(`Connexion demandée : ${name}`);
          connectBtn.textContent = "Connecté";
          if (panel) panel.classList.remove("hidden");
        } catch (error) {
          connectBtn.disabled = false;
          connectBtn.textContent = "Connecter";
          toast(`Connexion impossible : ${error}`);
        }
      });

      // Injection LMP : confirmation en 2 temps (armement « Confirmer ? » puis tir).
      const fire = card.querySelector(".bt-lmp-fire");
      let armed = false, armTimer = null;
      fire?.addEventListener("click", async () => {
        const opRaw = (card.querySelector(".bt-lmp-op")?.value || "").trim();
        const dataHex = (card.querySelector(".bt-lmp-data")?.value || "").trim();
        const opcode = opRaw.toLowerCase().startsWith("0x") ? parseInt(opRaw, 16) : parseInt(opRaw, 10);
        if (!Number.isInteger(opcode) || opcode < 0 || opcode > 255) { toast("Opcode invalide (0–255, ou 0x..)."); return; }
        if (!/^[0-9a-fA-F]+$/.test(dataHex) || dataHex.length % 2 !== 0 || dataHex.length > 30) { toast("Payload hex requis (2–30 chiffres, longueur paire)."); return; }
        if (!armed) {
          armed = true;
          fire.textContent = "Confirmer ?";
          fire.classList.add("ring-2", "ring-on-error");
          armTimer = setTimeout(() => { armed = false; fire.textContent = "Injecter"; fire.classList.remove("ring-2", "ring-on-error"); }, 4000);
          return;
        }
        clearTimeout(armTimer); armed = false;
        fire.classList.remove("ring-2", "ring-on-error");
        fire.disabled = true; fire.textContent = "Injection…";
        try {
          const res = await invoke("bt_lmp", { handle: opcode, dataHex });
          toast(`LMP injecté (opcode ${opcode}) : ${String(res || "ok").slice(0, 80)}`);
        } catch (error) {
          toast(`Injection LMP impossible : ${error}`);
        } finally {
          fire.disabled = false; fire.textContent = "Injecter";
        }
      });

      // F8 — GATT Explorer : connexion BLE (btleplug), énumération, lecture/écriture, notify.
      // Une seule session GATT à la fois (le scan/connexion partage le contrôleur HCI).
      const gattBtn = card.querySelector(".bt-gatt-btn");
      const gattPanel = card.querySelector(".bt-gatt-panel");
      const gattTree = card.querySelector(".bt-gatt-tree");
      gattBtn?.addEventListener("click", async () => {
        if (wifi.gattAddress === d.address) {
          gattBtn.disabled = true;
          await invoke("gatt_disconnect", { address: d.address }).catch(() => {});
          unlistenAll(wifi.gattUnlisten); wifi.gattUnlisten = null;
          wifi.gattAddress = null;
          gattPanel.classList.add("hidden");
          gattTree.innerHTML = "";
          gattBtn.disabled = false;
          gattBtn.textContent = "Explorer GATT";
          return;
        }
        if (wifi.gattAddress) {
          await invoke("gatt_disconnect", { address: wifi.gattAddress }).catch(() => {});
          unlistenAll(wifi.gattUnlisten); wifi.gattUnlisten = null;
          document.querySelectorAll(".bt-gatt-btn").forEach((b) => { b.textContent = "Explorer GATT"; });
          document.querySelectorAll(".bt-gatt-panel").forEach((p) => { p.classList.add("hidden"); });
        }
        gattBtn.disabled = true;
        gattBtn.textContent = "Connexion GATT…";
        gattPanel.classList.remove("hidden");
        gattTree.innerHTML = '<div class="font-data-sm text-data-sm text-on-surface-variant animate-pulse">Connexion…</div>';
        try {
          await invoke("gatt_connect", { address: d.address });
          wifi.gattAddress = d.address;
          gattTree.innerHTML = '<div class="font-data-sm text-data-sm text-on-surface-variant animate-pulse">Énumération des services…</div>';
          const services = await invoke("gatt_enumerate", { address: d.address });
          renderGattTree(gattTree, d.address, services);
          wifi.gattUnlisten = listen("nsdeck-gatt-notify", (ev) => onGattNotify(gattTree, ev.payload));
          gattBtn.textContent = "Fermer GATT";
        } catch (error) {
          gattTree.innerHTML = `<div class="font-data-sm text-data-sm text-error">GATT impossible : ${escapeHtml(String(error))}</div>`;
          gattBtn.textContent = "Explorer GATT";
          wifi.gattAddress = null;
        } finally {
          gattBtn.disabled = false;
        }
      });

      grid.appendChild(card);
    });
  }

  // F8 — rend l'arbre Services ▸ Caractéristiques d'une session GATT connectée.
  function renderGattTree(container, address, services) {
    container.innerHTML = "";
    if (!services || !services.length) {
      container.innerHTML = '<div class="font-data-sm text-data-sm text-on-surface-variant">Aucun service découvert.</div>';
      return;
    }
    services.forEach((svc) => {
      const box = document.createElement("div");
      box.className = "rounded-lg bg-surface-container p-2 flex flex-col gap-1.5";
      const head = document.createElement("div");
      head.className = "font-label-sm text-label-sm text-on-surface flex items-center gap-1.5";
      head.title = svc.uuid;
      head.innerHTML = `<span class="material-symbols-outlined text-[14px]">list_alt</span>${escapeHtml(shortUuid(svc.uuid))}`;
      box.appendChild(head);
      (svc.characteristics || []).forEach((ch) => box.appendChild(renderGattChar(address, ch)));
      container.appendChild(box);
    });
  }

  // Raccourcit un UUID 128 bits dérivé de la base SIG (0000XXXX-...-00805f9b34fb) en 0xXXXX.
  function shortUuid(uuid) {
    const m = /^0000([0-9a-f]{4})-0000-1000-8000-00805f9b34fb$/i.exec(uuid);
    return m ? `0x${m[1].toUpperCase()}` : uuid;
  }

  function renderGattChar(address, ch) {
    const row = document.createElement("div");
    row.className = "rounded-md bg-surface-container-high px-2.5 py-2 flex flex-col gap-1.5 ml-3";
    row.dataset.charUuid = ch.uuid;
    const props = (ch.properties || []);
    row.innerHTML =
      '<div class="flex items-center justify-between gap-2">' +
        `<span class="font-data-sm text-data-sm text-on-surface truncate" title="${escapeHtml(ch.uuid)}">${escapeHtml(shortUuid(ch.uuid))}</span>` +
        `<span class="font-data-sm text-data-sm text-on-surface-variant">${escapeHtml(props.join(", ") || "—")}</span>` +
      '</div>' +
      '<div class="flex flex-wrap items-center gap-1.5">' +
        (props.includes("read") ? '<button type="button" class="gatt-read min-h-[36px] px-2.5 rounded-lg bg-primary-container text-on-primary-container font-label-sm text-label-sm">Lire</button>' : "") +
        (props.includes("write") || props.includes("write_without_response")
          ? '<input type="text" class="gatt-write-hex min-h-[36px] w-24 px-2 rounded-lg bg-surface-container text-on-surface font-data-sm" placeholder="hex" />' +
            '<button type="button" class="gatt-write min-h-[36px] px-2.5 rounded-lg bg-surface-container text-on-surface font-label-sm text-label-sm">Écrire</button>'
          : "") +
        (props.includes("notify") || props.includes("indicate")
          ? '<button type="button" class="gatt-notify min-h-[36px] px-2.5 rounded-lg bg-surface-container text-on-surface font-label-sm text-label-sm">Notify</button>'
          : "") +
      '</div>' +
      '<div class="gatt-value font-data-sm text-data-sm text-secondary break-all"></div>';

    const valueEl = row.querySelector(".gatt-value");
    row.querySelector(".gatt-read")?.addEventListener("click", async () => {
      try {
        const hex = await invoke("gatt_read", { address, charUuid: ch.uuid });
        valueEl.textContent = `lu : ${hex || "(vide)"}`;
      } catch (error) {
        valueEl.textContent = `lecture impossible : ${error}`;
      }
    });
    row.querySelector(".gatt-write")?.addEventListener("click", async () => {
      const hex = (row.querySelector(".gatt-write-hex")?.value || "").trim();
      if (hex && (!/^[0-9a-fA-F]*$/.test(hex) || hex.length % 2 !== 0)) {
        valueEl.textContent = "hex invalide (longueur paire)";
        return;
      }
      try {
        await invoke("gatt_write", { address, charUuid: ch.uuid, hex });
        valueEl.textContent = "écrit.";
      } catch (error) {
        valueEl.textContent = `écriture impossible : ${error}`;
      }
    });
    const notifyBtn = row.querySelector(".gatt-notify");
    notifyBtn?.addEventListener("click", async () => {
      notifyBtn.disabled = true;
      try {
        await invoke("gatt_subscribe", { address, charUuid: ch.uuid });
        notifyBtn.textContent = "Notify ON";
        notifyBtn.classList.add("bg-tertiary-container/40", "text-tertiary");
      } catch (error) {
        valueEl.textContent = `souscription impossible : ${error}`;
        notifyBtn.disabled = false;
      }
    });
    return row;
  }

  // F8 — notification GATT reçue ({address, uuid, data_hex}) : met à jour la ligne concernée.
  function onGattNotify(container, payload) {
    if (!payload || wifi.gattAddress !== payload.address) return;
    const row = container.querySelector(`[data-char-uuid="${CSS.escape(payload.uuid)}"]`);
    const valueEl = row && row.querySelector(".gatt-value");
    if (valueEl) valueEl.textContent = `notif : ${payload.data_hex || "(vide)"}`;
  }

  function setScanBusy(toggle, busy) {
    if (!toggle) return;
    const icon = toggle.querySelector(".material-symbols-outlined");
    const label = toggle.querySelector("span:not(.material-symbols-outlined)");
    if (icon) icon.classList.toggle("animate-spin", busy);
    if (label) label.textContent = busy ? "Scan…" : "Scan Actif";
  }

  function renderNetworks(grid, template, nets) {
    grid.innerHTML = "";
    if (!nets.length) {
      grid.innerHTML = '<div class="col-span-full p-6 text-on-surface-variant font-data-md">Aucun réseau détecté.</div>';
      return;
    }
    nets.forEach((net) => {
      const card = template.cloneNode(true);
      fillTargetCard(card, net);
      grid.appendChild(card);
    });
  }

  function fillTargetCard(card, net) {
    card.setAttribute("data-category", "wifi");
    card.setAttribute("data-rssi", String(net.rssi));
    const h2 = card.querySelector("h2");
    if (h2) h2.textContent = net.ssid || "(SSID masqué)";
    const badgeRow = card.querySelector(".flex.items-center.gap-2.flex-wrap");
    const badges = badgeRow ? Array.from(badgeRow.children).filter((n) => n.tagName === "SPAN") : [];
    if (badges[0]) badges[0].textContent = net.channel > 0 ? `CH ${net.channel}` : "CH ?";
    if (badges[1]) badges[1].textContent = net.security || "?";
    // F6 — PMF (802.11w) : badge cadenas quand l'AP l'annonce (deauth probablement ignoré).
    if (badgeRow && (net.pmf === "capable" || net.pmf === "required")) {
      const pmfBadge = document.createElement("span");
      pmfBadge.className = "px-2 py-0.5 rounded-full bg-error-container/20 text-error font-data-sm text-data-sm flex items-center gap-1";
      pmfBadge.title = net.pmf === "required" ? "PMF requis" : "PMF pris en charge";
      pmfBadge.innerHTML = '<span class="material-symbols-outlined text-[14px]">lock</span>PMF';
      badgeRow.appendChild(pmfBadge);
    }
    const bssid = card.querySelector(".font-data-md.truncate");
    if (bssid) bssid.textContent = `BSSID: ${net.bssid}`;
    const dbm = card.querySelector(".font-data-lg");
    if (dbm) dbm.textContent = `${net.rssi} dBm`;
    const bar = card.querySelector(".h-full.rounded-full");
    if (bar) bar.style.width = `${Math.max(5, Math.min(100, Math.round((net.rssi + 90) / 60 * 100)))}%`;
    const btn = card.querySelector(".target-btn");
    if (btn) btn.addEventListener("click", (e) => {
      e.stopPropagation();
      armAndGo(net, null);
    });

    // Reorganisation en colonne : la ligne d'origine + un panneau d'attaques
    // depliable, DANS la card (clic sur la ligne = ouvrir/fermer).
    const rowKids = Array.from(card.children);
    const rowWrap = document.createElement("div");
    rowWrap.className = "flex items-center justify-between gap-4 w-full cursor-pointer";
    rowKids.forEach((k) => rowWrap.appendChild(k));
    card.classList.remove("items-center", "justify-between");
    card.classList.add("flex-col", "items-stretch", "gap-3");
    card.appendChild(rowWrap);
    const panel = buildAttackPanel(net);
    card.appendChild(panel);
    rowWrap.addEventListener("click", (e) => {
      if (e.target.closest(".target-btn")) return;
      panel.classList.toggle("hidden");
    });
  }

  // Attaques possibles pour un reseau, selon sa securite.
  function attacksFor(net) {
    const sec = (net.security || "").toUpperCase();
    const wpa = /WPA|PSK|SAE|RSN/.test(sec);
    const list = [
      { label: "Deauth", icon: "wifi_off", action: "deauth", cls: "bg-secondary-container/40 text-on-surface ring-1 ring-secondary-container" },
      { label: "Clients", icon: "devices", action: "clients", cls: "bg-surface-container text-on-surface ring-1 ring-primary-container/50" },
    ];
    list.push(wpa
      ? { label: "Handshake", icon: "vpn_key", action: "handshake", cls: "bg-surface-container text-on-surface ring-1 ring-primary-container/50" }
      : { label: "Ouvert — pas de handshake", icon: "lock_open", action: null, cls: "bg-surface-container text-on-surface-variant" });
    return list;
  }

  function buildAttackPanel(net) {
    const wrap = document.createElement("div");
    wrap.className = "hidden flex flex-wrap gap-2 pt-3 border-t border-outline-variant/30";
    attacksFor(net).forEach((a) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = `min-h-[44px] px-3 rounded-lg font-label-md text-label-md flex items-center gap-1.5 active:scale-95 transition-all ${a.cls}`;
      b.innerHTML = `<span class="material-symbols-outlined text-[18px]">${a.icon}</span>${escapeHtml(a.label)}`;
      if (a.action) {
        b.addEventListener("click", (e) => { e.stopPropagation(); armAndGo(net, a.action); });
      } else {
        b.disabled = true;
        b.classList.add("opacity-50");
      }
      wrap.appendChild(b);
    });
    return wrap;
  }

  // Cible un reseau et saute a la Console (avec une action pre-armee eventuelle).
  function armAndGo(net, action) {
    wifi.target = net;
    wifi.pendingAction = action;
    navigate("console");
  }

  function applyScanFilter(root) {
    const grid = root.querySelector("#targets-grid");
    if (!grid) return;
    const wifiTab = wifi.scanTab === "wifi";
    grid.querySelectorAll(".target-card").forEach((c) => c.classList.toggle("hidden", !wifiTab));
    let note = grid.querySelector("#scan-note");
    if (!wifiTab) {
      if (!note) {
        note = document.createElement("div");
        note.id = "scan-note";
        note.className = "col-span-full p-6 text-on-surface-variant font-data-md";
        grid.appendChild(note);
      }
      note.textContent = "Ce scan couvre les points d'accès Wi-Fi. (Clients associés / Bluetooth : à venir.)";
      note.classList.remove("hidden");
    } else if (note) {
      note.classList.add("hidden");
    }
  }

  // ---------- Wireshark Lite ----------
  function wireWireshark(root) {
    const tbody = root.querySelector("tbody");
    if (!tbody) return;
    const rowTpl = tbody.querySelector("tr.packet-row");
    const rowTemplate = rowTpl ? rowTpl.cloneNode(true) : null;
    tbody.innerHTML = "";
    wifi.packets = [];
    wifi.selected = null;
    wifi.filter = "ALL";
    updateChanLabels(root);

    const pills = Array.from(root.querySelectorAll(".filter-pill"));
    pills.forEach((p) => p.addEventListener("click", () => {
      pills.forEach((x) => setPill(x, false));
      setPill(p, true);
      wifi.filter = p.textContent.trim().toUpperCase();
      applyPacketFilter(tbody);
    }));

    const footBtn = (label) => Array.from(root.querySelectorAll("footer button, nav button"))
      .find((b) => b.textContent.trim().toLowerCase().includes(label));
    const rec = footBtn("rec");
    const stop = footBtn("stop");
    const chan = footBtn("channel");
    // Marque stable du libellé de canal (son texte change entre CH xx et AUTO).
    const chSpan = Array.from(root.querySelectorAll("span")).find((s) => /CH\s*\d+.*MHz/i.test(s.textContent));
    if (chSpan) chSpan.id = "ws-chan";
    if (rec) rec.addEventListener("click", () => startWiresharkCapture(root, rowTemplate, tbody));
    if (stop) stop.addEventListener("click", () => stopWiresharkCapture(root));
    if (chan) { chan.id = "ws-hop-btn"; chan.addEventListener("click", () => toggleHop(root)); }
    updateChanLabels(root);
    updateChanBtnUi(root);
    // Télémétrie footer réinitialisée (plus de mock « 1,420 » / « 64/s »).
    updatePkts(root, 0); setRate(root, "0/s"); wifi._rateT = null;
    setRecUi(root, "stopped");
  }

  // Bascule le channel hopping. Si une capture tourne, l'applique à chaud ;
  // sinon il est « armé » et démarrera avec la prochaine capture (REC).
  async function toggleHop(root) {
    const next = !wifi.hop;
    if (wifi.capture) {
      try {
        if (next) { await invoke("hop_start", {}); toast("Channel hopping actif (1·6·11·36·40·44·48)"); }
        else { await invoke("hop_stop"); toast("Channel hopping arrêté — retour canal fixe"); }
        wifi.hop = next;
      } catch (e) { toast(`Hop : ${e}`); }
    } else {
      wifi.hop = next;
      toast(next ? "Channel hopping armé — démarre avec REC" : "Channel hopping désarmé");
    }
    updateChanLabels(root);
    updateChanBtnUi(root);
  }

  function updateChanBtnUi(root) {
    const btn = root.querySelector("#ws-hop-btn");
    if (!btn) return;
    btn.classList.toggle("ring-2", wifi.hop);
    btn.classList.toggle("ring-primary", wifi.hop);
    btn.classList.toggle("text-primary", wifi.hop);
  }

  function setPill(pill, on) {
    pill.classList.toggle("ring-2", on);
    pill.classList.toggle("ring-primary", on);
    pill.classList.toggle("text-primary", on);
    pill.classList.toggle("text-on-surface-variant", !on);
  }

  function updateChanLabels(root) {
    const span = root.querySelector("#ws-chan")
      || Array.from(root.querySelectorAll("span")).find((s) => /CH\s*\d+.*MHz/i.test(s.textContent));
    if (span) {
      span.textContent = wifi.hop
        ? "CH ⟳ AUTO (1-48)"
        : `CH ${String(wifi.channel).padStart(2, "0")} (${chanFreq(wifi.channel)} MHz)`;
    }
    const iface = Array.from(root.querySelectorAll("span")).find((s) => s.textContent.trim() === "wlan0mon");
    if (iface) iface.textContent = wifi.capture ? "wlp1s0 (mon)" : "wlp1s0";
  }

  function setRecUi(root, state) {
    const dot = root.querySelector("h1.font-label-lg")?.previousElementSibling
      || root.querySelector(".animate-pulse");
    const live = state === "live";
    const starting = state === "starting";
    if (dot) {
      dot.classList.toggle("bg-tertiary", live);
      dot.classList.toggle("bg-secondary-container", !live);
      dot.classList.toggle("animate-pulse", live || starting);
    }
    if (starting) toast("Activation du mode moniteur… (~15 s, le Wi-Fi est coupé)");
  }

  async function startWiresharkCapture(root, rowTemplate, tbody) {
    if (wifi.capture) return;
    setRecUi(root, "starting");
    try {
      if (!wifi.unlisten) {
        wifi.unlisten = Promise.all([
          listen("nsdeck-capture", (ev) => onPackets(root, rowTemplate, tbody, ev.payload)),
          listen("nsdeck-capture-stopped", () => { wifi.capture = null; setRecUi(root, "stopped"); updateChanLabels(root); }),
        ]);
      }
      const info = await invoke("capture_start", { channel: wifi.channel });
      wifi.capture = info;
      wifi.lastFile = info.file;
      setRecUi(root, "live");
      // Channel hopping armé : on le lance une fois le moniteur actif.
      if (wifi.hop) { try { await invoke("hop_start", {}); } catch (_) {} }
      updateChanLabels(root);
      toast(wifi.hop ? "Capture + channel hopping" : `Capture en cours — CH ${info.channel}`);
    } catch (e) {
      setRecUi(root, "stopped");
      toast(`Capture : ${e}`);
    }
  }

  async function stopWiresharkCapture(root) {
    try { await invoke("capture_stop"); } catch (_) {}
    try { await invoke("monitor_off"); } catch (_) {}
    wifi.capture = null;
    setRate(root, "0/s"); wifi._rateT = null;
    setRecUi(root, "stopped");
    updateChanLabels(root);
  }

  function onPackets(root, rowTemplate, tbody, payload) {
    if (!rowTemplate) return;
    const pkts = payload.packets || [];
    pkts.forEach((p) => {
      wifi.packets.push(p);
      const row = rowTemplate.cloneNode(true);
      const tds = row.querySelectorAll("td");
      const cls = classifyProto(p);
      if (tds[0]) tds[0].textContent = p.no;
      if (tds[1]) tds[1].textContent = p.time;
      const badge = tds[2] && tds[2].querySelector("span");
      if (badge) { badge.textContent = cls.label; badge.className = `px-2 py-0.5 rounded-full font-label-sm text-label-sm ${cls.badge}`; }
      if (tds[3]) tds[3].textContent = p.src;
      if (tds[4]) tds[4].textContent = "—";
      if (tds[5]) tds[5].textContent = p.info;
      row.className = "packet-row min-h-[52px] cursor-pointer transition-colors";
      row.setAttribute("data-proto", cls.filter);
      row.addEventListener("click", () => selectPacket(p));
      tbody.appendChild(row);
    });
    while (tbody.children.length > 300) tbody.removeChild(tbody.firstChild);
    applyPacketFilter(tbody);
    updatePkts(root, payload.total != null ? payload.total : wifi.packets.length);
  }

  async function selectPacket(p) {
    wifi.selected = p;
    if (wifi.capture) {
      wifi.lastFile = wifi.capture.file;
      try { await invoke("capture_stop"); } catch (_) {}
      try { await invoke("monitor_off"); } catch (_) {}
      wifi.capture = null;
    }
    navigate("inspecteur");
  }

  function classifyProto(p) {
    const info = (p.info || "").toLowerCase();
    const proto = (p.proto || "").toUpperCase();
    if (/eapol|key \(message|handshake/.test(info) || proto === "EAPOL")
      return { label: "EAPOL", filter: "EAPOL", badge: "bg-error-container/40 text-error" };
    if (/deauth/.test(info))
      return { label: "DEAUTH", filter: "DEAUTH", badge: "bg-secondary-container/30 text-secondary" };
    if (/beacon/.test(info))
      return { label: "BEACON", filter: "BEACON", badge: "bg-tertiary-container/20 text-tertiary" };
    if (/probe/.test(info))
      return { label: "PROBE", filter: "PROBE", badge: "bg-primary-container/20 text-primary" };
    if (/ble|advertis|adv_ind/.test(info))
      return { label: "BLE ADV", filter: "BLE ADV", badge: "bg-primary-container/20 text-primary" };
    return { label: proto || "802.11", filter: "ALL", badge: "bg-tertiary-container/20 text-tertiary" };
  }

  function applyPacketFilter(tbody) {
    const f = wifi.filter;
    tbody.querySelectorAll("tr.packet-row").forEach((r) => {
      const show = f === "ALL" || r.getAttribute("data-proto") === f;
      r.classList.toggle("hidden", !show);
    });
  }

  function updatePkts(root, total) {
    const span = Array.from(root.querySelectorAll("footer span")).find((s) => /PKTS/i.test(s.textContent));
    const strong = span && span.querySelector("strong");
    if (strong) strong.textContent = total.toLocaleString("fr-FR");
    // Débit réel (paquets/s) calculé sur l'intervalle, au lieu du mock « 64/s ».
    const now = Date.now();
    if (wifi._rateT) {
      const dt = (now - wifi._rateT) / 1000;
      if (dt >= 0.3) {
        const rate = Math.max(0, Math.round((total - wifi._rateN) / dt));
        setRate(root, `${rate}/s`);
        wifi._rateT = now; wifi._rateN = total;
      }
    } else {
      wifi._rateT = now; wifi._rateN = total;
    }
  }

  function setRate(root, text) {
    const span = Array.from(root.querySelectorAll("footer span")).find((s) => /RATE/i.test(s.textContent));
    const strong = span && span.querySelector("strong");
    if (strong) strong.textContent = text;
  }

  // ---------- Inspecteur ----------
  async function wireInspecteur(root) {
    const back = Array.from(root.querySelectorAll("button, a")).find((b) =>
      /arrow_back|chevron_left/.test(b.innerHTML) || /retour/i.test(b.textContent));
    tag(back, "wireshark");
    wireInspectorTabs(root);

    const p = wifi.selected;
    const file = wifi.lastFile;
    const title = root.querySelector("header h1");
    if (title && p) title.innerHTML = `Trame #${escapeHtml(String(p.no))} • <span class="text-secondary">${escapeHtml(p.proto || "802.11")}</span>`;

    const copy = root.querySelector("#btn-copy-hex");
    if (copy) copy.addEventListener("click", () => {
      const pre = root.querySelector("#view-hex pre");
      if (pre && navigator.clipboard) navigator.clipboard.writeText(pre.textContent).then(() => toast("Hex copié"), () => {});
    });
    const prev = root.querySelector("#btn-prev");
    const next = root.querySelector("#btn-next");
    if (prev) prev.addEventListener("click", () => stepFrame(root, -1));
    if (next) next.addEventListener("click", () => stepFrame(root, 1));

    if (!file) { setInspectorEmpty(root, "Sélectionnez une capture dans le gestionnaire PCAP ou une trame dans Wireshark Lite."); return; }
    if (isBtFile(file)) { await loadBtCapture(root, file, (p && p.no) || 1); return; }
    if (!p) { setInspectorEmpty(root, "Sélectionnez une trame dans Wireshark Lite."); return; }
    await loadFrame(root, file, p.no);
  }

  function isBtFile(file) { return typeof file === "string" && /\.btsnoop$/i.test(file); }

  // Charge et décode une capture BLE (btsnoop) d'un coup, puis affiche la trame demandée.
  async function loadBtCapture(root, file, number) {
    try {
      if (!wifi.btFrames || wifi.btFile !== file) {
        setInspectorEmpty(root, "Décodage de la capture BLE…");
        wifi.btFrames = await invoke("bt_decode", { path: file });
        wifi.btFile = file;
      }
      if (!wifi.btFrames.length) { setInspectorEmpty(root, "Capture BLE vide (aucune trame HCI retenue)."); return; }
      const idx = Math.max(0, Math.min(wifi.btFrames.length - 1, (Number(number) || 1) - 1));
      wifi.selected = { no: idx + 1, proto: "BLE" };
      renderBtFrame(root, wifi.btFrames[idx]);
    } catch (e) {
      setInspectorEmpty(root, `Décodage BLE impossible : ${e}`);
    }
  }

  // Rend une trame BT décodée (BtFrame) dans les vues Décodé + Hex de l'Inspecteur.
  function renderBtFrame(root, f) {
    const total = (wifi.btFrames || []).length;
    const title = root.querySelector("header h1");
    if (title) title.innerHTML = `Trame #${escapeHtml(String(f.number))}<span class="text-on-surface-variant font-data-md">/${total}</span> • <span class="text-secondary">${escapeHtml(f.protocol || "BLE")}</span>`;
    const badge = root.querySelector("#frame-badge");
    if (badge) badge.textContent = "Bluetooth LE";
    const fieldsTxt = (f.fields || []).map((x) => `  ${x.name}: ${x.value}`).join("\n");
    const text =
      `${f.protocol || "BLE"}  —  ${f.status || "ok"}\n` +
      `  Résumé: ${f.summary || "—"}\n` +
      `  Horodatage: +${Number(f.time_offset || 0).toFixed(3)} s\n` +
      `Champs (${(f.fields || []).length})\n${fieldsTxt}`;
    renderDecoded(root, text);
    renderHex(root, f.hex);
  }

  async function loadFrame(root, file, number) {
    try {
      const d = await invoke("inspect_frame", { file, number });
      renderDecoded(root, d.decoded);
      renderHex(root, d.hex);
    } catch (e) {
      setInspectorEmpty(root, `Décodage impossible : ${e}`);
    }
  }

  function stepFrame(root, dir) {
    if (!wifi.selected) return;
    // Capture BLE : navigation dans les trames décodées en cache.
    if (isBtFile(wifi.lastFile) && wifi.btFrames && wifi.btFrames.length) {
      const i = Math.max(0, Math.min(wifi.btFrames.length - 1, (wifi.selected.no || 1) - 1 + dir));
      wifi.selected = { no: i + 1, proto: "BLE" };
      renderBtFrame(root, wifi.btFrames[i]);
      return;
    }
    let targetNo;
    if (wifi.packets.length) {
      const i = wifi.packets.findIndex((x) => x.no === wifi.selected.no);
      const j = i < 0 ? 0 : Math.max(0, Math.min(wifi.packets.length - 1, i + dir));
      wifi.selected = wifi.packets[j];
      targetNo = wifi.selected.no;
    } else {
      // Pcap ouvert sans resumes (depuis le gestionnaire PCAP) : pas numerique.
      targetNo = Math.max(1, (wifi.selected.no || 1) + dir);
      wifi.selected = Object.assign({}, wifi.selected, { no: targetNo });
    }
    const title = root.querySelector("header h1");
    if (title) title.innerHTML = `Trame #${escapeHtml(String(targetNo))} • <span class="text-secondary">${escapeHtml(wifi.selected.proto || "802.11")}</span>`;
    if (wifi.lastFile) loadFrame(root, wifi.lastFile, targetNo);
  }

  function wireInspectorTabs(root) {
    const td = root.querySelector("#tab-decoded");
    const th = root.querySelector("#tab-hex");
    const vd = root.querySelector("#view-decoded");
    const vh = root.querySelector("#view-hex");
    if (!td || !th || !vd || !vh) return;
    const sel = (decoded) => {
      vd.classList.toggle("hidden", !decoded);
      vh.classList.toggle("hidden", decoded);
      td.classList.toggle("ring-2", decoded);
      td.classList.toggle("ring-primary-container", decoded);
      th.classList.toggle("ring-2", !decoded);
      th.classList.toggle("ring-primary-container", !decoded);
    };
    td.addEventListener("click", () => sel(true));
    th.addEventListener("click", () => sel(false));
    sel(true);
  }

  function parseLayers(text) {
    const layers = [];
    let cur = null;
    String(text).split("\n").forEach((line) => {
      if (!line.trim()) return;
      if (/^\S/.test(line)) { cur = { title: line.trim(), body: [] }; layers.push(cur); }
      else if (cur) cur.body.push(line.replace(/^\s+/, ""));
    });
    return layers;
  }

  function renderDecoded(root, text) {
    const sec = root.querySelector("#view-decoded");
    if (!sec) return;
    const layers = parseLayers(text);
    if (!layers.length) { sec.innerHTML = '<p class="p-4 text-on-surface-variant font-data-md">Aucune donnée décodée.</p>'; return; }
    sec.innerHTML = layers.map((l, i) => `
      <article class="layer-card bg-surface-container-high rounded-xl p-5 flex flex-col gap-3 ${i === 0 ?"ring-2 ring-primary-container halo-cyan" : ""}">
        <div class="flex items-center gap-3">
          <div class="w-11 h-11 rounded-lg bg-primary-container/20 text-primary flex items-center justify-center shrink-0">
            <span class="material-symbols-outlined">layers</span>
          </div>
          <h2 class="font-headline-sm text-headline-sm text-on-surface">${escapeHtml(l.title)}</h2>
        </div>
        <pre class="bg-surface-container-lowest rounded-lg p-3.5 font-data-sm text-data-sm text-on-surface-variant overflow-x-auto no-scrollbar whitespace-pre-wrap">${escapeHtml(l.body.join("\n"))}</pre>
      </article>`).join("");
  }

  function renderHex(root, text) {
    const pre = root.querySelector("#view-hex pre");
    if (pre) pre.textContent = text && text.trim() ? text : "(hex indisponible)";
    const h2 = root.querySelector("#view-hex h2");
    if (h2 && wifi.selected) h2.textContent = `Hex Dump — Trame #${wifi.selected.no}`;
  }

  function setInspectorEmpty(root, msg) {
    const sec = root.querySelector("#view-decoded");
    if (sec) sec.innerHTML = `<p class="p-4 text-on-surface-variant font-data-md">${escapeHtml(msg)}</p>`;
    const pre = root.querySelector("#view-hex pre");
    if (pre) pre.textContent = "";
  }

  // ---------- Console d'attaque ----------
  function wireConsole(root) {
    renderTargetBanner(root);
    root.querySelectorAll(".module-tile").forEach((t) => setTileActive(t, false));
    wifi.deauthOn = false; wifi.handshakeOn = false; wifi.deauthClient = null;
    wifi.sent = 0; wifi.eapol = 0; wifi.clients = [];
    const counter = root.querySelector("#packet-counter");
    if (counter) counter.textContent = "0";
    const hs = root.querySelector("#handshake-status");
    if (hs) hs.textContent = "0 EAPOL";
    clearConsoleLog(root);
    ensureClientsPanel(root);
    wireBtSpoof(root);
    wireRogueAp(root);
    wirePmkid(root);
    wireSsidBrute(root);
    updateLive(root);
    handlePendingAction(root);
  }

  // F9 — spoof d'adresse BD_ADDR (contrôleur), complément du spoof advertising (tuile
  // BTLE ci-dessus). Action one-shot : refusée côté backend si un lien BT est actif.
  function wireBtSpoof(root) {
    const input = root.querySelector("#bt-spoof-addr");
    const btn = root.querySelector("#bt-spoof-btn");
    if (!input || !btn || btn.dataset.wired) return;
    btn.dataset.wired = "1";
    btn.addEventListener("click", async () => {
      const addr = input.value.trim();
      if (!addr) { toast("Adresse BD_ADDR requise."); return; }
      btn.disabled = true;
      try {
        const out = await invoke("bt_spoof", { addr });
        toast(`Adresse changée : ${out.split("\n").pop() || "OK"}`);
      } catch (error) {
        toast(`Spoof impossible : ${error}`);
      } finally {
        btn.disabled = false;
      }
    });
  }

  // F7 (MVP) — Rogue AP ouvert/WPA2. Prend la radio (mode alterné, exclusif du moniteur) :
  // démarrer stoppe toute capture/deauth/scan en cours côté UI, par cohérence avec le
  // backend qui refuse si le moniteur est actif.
  function wireRogueAp(root) {
    const ssidInput = root.querySelector("#ap-ssid");
    const channelInput = root.querySelector("#ap-channel");
    const passInput = root.querySelector("#ap-passphrase");
    const startBtn = root.querySelector("#ap-start-btn");
    const stopBtn = root.querySelector("#ap-stop-btn");
    const badge = root.querySelector("#ap-status-badge");
    if (!startBtn || !stopBtn || startBtn.dataset.wired) return;
    startBtn.dataset.wired = "1";

    function setBadge(active) {
      if (!badge) return;
      badge.textContent = active ? "ACTIF" : "INACTIF";
      badge.classList.toggle("bg-error-container/20", active);
      badge.classList.toggle("text-error", active);
      badge.classList.toggle("bg-surface-container", !active);
      badge.classList.toggle("text-on-surface-variant", !active);
    }

    startBtn.addEventListener("click", async () => {
      const ssid = (ssidInput?.value || "").trim();
      const channel = parseInt(channelInput?.value || "6", 10);
      const passphrase = (passInput?.value || "").trim();
      if (!ssid) { toast("SSID requis."); return; }
      startBtn.disabled = true;
      try {
        await emergencyStopAll(root); // libère le moniteur avant de prendre la radio en AP
        const info = await invoke("ap_start", { ssid, channel, passphrase: passphrase || null });
        setBadge(true);
        toast(`Rogue AP « ${info.ssid} » démarré (ch${info.channel}${info.open ? ", ouvert" : ", WPA2"})`);
      } catch (error) {
        toast(`Rogue AP impossible : ${error}`);
      } finally {
        startBtn.disabled = false;
      }
    });

    stopBtn.addEventListener("click", async () => {
      stopBtn.disabled = true;
      try {
        await invoke("ap_stop");
        setBadge(false);
        toast("Rogue AP arrêté.");
      } catch (error) {
        toast(`Arrêt impossible : ${error}`);
      } finally {
        stopBtn.disabled = false;
      }
    });
  }

  // F1b — PMKID actif/clientless : sollicite la cible courante (wifi.target) par une rafale
  // d'Authentication+Association Request ; l'éventuelle réponse est captée par la capture
  // handshake déjà en cours (ailleurs dans cette vue), pas démarrée ici.
  function wirePmkid(root) {
    const btn = root.querySelector("#pmkid-solicit-btn");
    const status = root.querySelector("#pmkid-status");
    if (!btn || btn.dataset.wired) return;
    btn.dataset.wired = "1";
    btn.addEventListener("click", async () => {
      if (!wifi.target) { toast("Sélectionnez une cible dans le Scanner"); return; }
      if (!wifi.target.ssid) { toast("SSID masqué : la sollicitation a besoin du SSID en clair."); return; }
      btn.disabled = true;
      if (status) status.textContent = "Envoi…";
      try {
        const sent = await invoke("pmkid_solicit", { bssid: wifi.target.bssid, ssid: wifi.target.ssid, rounds: 5 });
        if (status) status.textContent = `${sent} sollicitations envoyées.`;
        toast("PMKID sollicité — vérifiez la capture handshake.");
      } catch (error) {
        if (status) status.textContent = "";
        toast(`Sollicitation impossible : ${error}`);
      } finally {
        btn.disabled = false;
      }
    });
  }

  // Vide le journal de suivi (lignes mock [TX]/[RX] de la maquette).
  function clearConsoleLog(root) {
    const log = Array.from(root.querySelectorAll("aside .space-y-1")).pop();
    if (log) log.innerHTML = '<div class="text-on-surface-variant/70">En attente d\'activité…</div>';
  }

  // Ajoute (une fois) un panneau "Clients associés" dans la colonne de suivi.
  function ensureClientsPanel(root) {
    const aside = root.querySelector("aside");
    if (!aside || aside.querySelector("#clients-panel")) return;
    const panel = document.createElement("div");
    panel.id = "clients-panel";
    panel.className = "bg-surface-container-lowest rounded-lg p-3 flex flex-col gap-2";
    panel.innerHTML =
      '<div class="flex items-center justify-between">' +
        '<h3 class="font-label-lg text-label-lg text-on-surface">Clients associés</h3>' +
        '<button id="clients-scan-btn" type="button" class="min-h-[40px] px-3 rounded-lg bg-primary-container text-on-primary-container font-label-md text-label-md flex items-center gap-1.5 active:scale-95 transition-all">' +
          '<span class="material-symbols-outlined text-[18px]">radar</span>Scanner</button>' +
      '</div>' +
      '<div id="clients-list" class="flex flex-col gap-1.5 font-data-sm text-data-sm text-on-surface-variant">' +
        '<div class="text-on-surface-variant/70">Aucun scan. « Scanner » capture ~6 s en moniteur.</div>' +
      '</div>';
    // Inserer avant le bouton d'arret d'urgence (dernier enfant de l'aside).
    const stop = aside.querySelector('button[onclick="emergencyStop()"]');
    if (stop) aside.insertBefore(panel, stop); else aside.appendChild(panel);
    const btn = panel.querySelector("#clients-scan-btn");
    if (btn) btn.addEventListener("click", () => scanClients(root));
  }

  async function scanClients(root) {
    if (!wifi.target) { toast("Sélectionnez une cible dans le Scanner"); return; }
    const btn = root.querySelector("#clients-scan-btn");
    const list = root.querySelector("#clients-list");
    if (btn) { btn.disabled = true; btn.classList.add("opacity-60"); }
    if (list) list.innerHTML = '<div class="text-on-surface-variant/70 animate-pulse">Moniteur + capture ~6 s…</div>';
    try {
      const clients = await invoke("clients_scan", { bssid: wifi.target.bssid, channel: wifi.target.channel });
      wifi.clients = clients || [];
      renderClients(root);
    } catch (e) {
      if (list) list.innerHTML = `<div class="text-secondary">Scan clients : ${escapeHtml(String(e))}</div>`;
    } finally {
      if (btn) { btn.disabled = false; btn.classList.remove("opacity-60"); }
      // Le scan laisse l'interface en moniteur ; on la libère si rien d'autre ne tourne.
      releaseMonitorIfIdle();
    }
  }

  function renderClients(root) {
    const list = root.querySelector("#clients-list");
    if (!list) return;
    if (!wifi.clients.length) {
      list.innerHTML = '<div class="text-on-surface-variant/70">Aucun client détecté (AP peut-être inactive).</div>';
      return;
    }
    list.innerHTML = "";
    wifi.clients.forEach((c) => {
      const row = document.createElement("div");
      row.className = "flex items-center justify-between gap-2 bg-surface-container rounded-md px-2.5 py-1.5";
      row.innerHTML =
        `<span class="text-on-surface truncate">${escapeHtml(c.mac)}</span>` +
        `<span class="text-on-surface-variant/70 shrink-0">${c.packets} pq</span>`;
      const kill = document.createElement("button");
      kill.type = "button";
      kill.className = "client-deauth min-h-[36px] px-2.5 rounded-md bg-secondary-container/40 text-on-surface ring-1 ring-secondary-container font-label-sm text-label-sm flex items-center gap-1 active:scale-95 shrink-0";
      kill.innerHTML = '<span class="material-symbols-outlined text-[16px]">wifi_off</span>Deauth';
      kill.addEventListener("click", () => toggleClientDeauth(root, c.mac, kill));
      row.appendChild(kill);
      list.appendChild(row);
    });
  }

  // Deauth ciblé sur un client (bascule). Exclusif avec le deauth broadcast.
  async function toggleClientDeauth(root, mac, btn) {
    if (!wifi.target) return;
    // Clic sur le client déjà visé -> arrêt.
    if (wifi.deauthClient === mac) {
      try { await invoke("deauth_stop"); } catch (_) {}
      wifi.deauthClient = null; wifi.deauthOn = false;
      setClientDeauthUi(root, null);
      updateLive(root); releaseMonitorIfIdle();
      return;
    }
    try {
      try { await invoke("deauth_stop"); } catch (_) {}
      // Coupe le deauth broadcast s'il tournait.
      const bTile = findModuleTile(root, "deauth");
      if (bTile) setTileActive(bTile, false);
      wifi.deauthOn = false;
      if (!wifi.deauthUnlisten) {
        wifi.deauthUnlisten = listen("nsdeck-deauth", (ev) => {
          wifi.sent = ev.payload.sent;
          const c = root.querySelector("#packet-counter");
          if (c) c.textContent = wifi.sent.toLocaleString("fr-FR");
        });
      }
      setClientDeauthUi(root, mac);
      if (btn) btn.innerHTML = '<span class="material-symbols-outlined text-[16px]">hourglass_top</span>…';
      toast(`Deauth ciblé → ${mac} (moniteur ~15 s)`);
      await invoke("deauth_start", { bssid: wifi.target.bssid, client: mac, channel: wifi.target.channel });
      wifi.deauthClient = mac; wifi.deauthOn = true;
      setClientDeauthUi(root, mac);
      updateLive(root);
    } catch (e) {
      wifi.deauthClient = null; setClientDeauthUi(root, null);
      toast(`Deauth ciblé : ${e}`);
    }
  }

  // Met en évidence le bouton du client visé, réinitialise les autres.
  function setClientDeauthUi(root, mac) {
    const rows = root.querySelectorAll("#clients-list > div");
    rows.forEach((row) => {
      const macSpan = row.querySelector("span");
      const btn = row.querySelector(".client-deauth");
      if (!btn) return;
      const on = mac && macSpan && macSpan.textContent === mac;
      btn.innerHTML = on
        ? '<span class="material-symbols-outlined text-[16px]">stop</span>Stop'
        : '<span class="material-symbols-outlined text-[16px]">wifi_off</span>Deauth';
      btn.classList.toggle("ring-2", !!on);
      btn.classList.toggle("ring-secondary-container", !!on);
    });
  }

  function findModuleTile(root, kind) {
    return Array.from(root.querySelectorAll(".module-tile"))
      .find((t) => (t.getAttribute("onclick") || "").includes(`'${kind}'`));
  }

  // Exécute l'action pré-armée venue de la card Scanner.
  function handlePendingAction(root) {
    const action = wifi.pendingAction;
    wifi.pendingAction = null;
    if (!action) return;
    if (action === "clients") { scanClients(root); return; }
    const tile = findModuleTile(root, action);
    if (tile) tile.click();
  }

  function renderTargetBanner(root) {
    const banner = root.querySelector("section .font-data-lg");
    const t = wifi.target;
    if (banner) {
      banner.innerHTML = t
        ? `Cible : <strong class="text-primary">${escapeHtml(t.ssid || "(masqué)")}</strong> • CH ${t.channel} • <span class="text-on-surface-variant">${escapeHtml(t.bssid)}</span>`
        : 'Aucune cible — <span class="text-on-surface-variant">sélectionnez-en une dans le Scanner</span>';
    }
    const chips = root.querySelectorAll("section .rounded-full.font-data-sm");
    if (chips[0]) chips[0].textContent = t ? `${t.band === "5g" ? "5 GHz" : t.band === "6g" ? "6 GHz" : "2.4 GHz"}` : "—";
    if (chips[1]) chips[1].textContent = t ? `RSSI ${t.rssi} dBm` : "RSSI —";

    // F6 — PMF (802.11w) : le deauth unicast est souvent ignoré par un AP protégé.
    const pmfBanner = root.querySelector("#pmf-warning");
    const pmfText = root.querySelector("#pmf-warning-text");
    const pmf = t && t.pmf;
    if (pmfBanner && pmfText) {
      if (pmf === "required") {
        pmfText.textContent = "PMF requis — le deauth sera très probablement ignoré par cet AP.";
        pmfBanner.classList.remove("hidden");
      } else if (pmf === "capable") {
        pmfText.textContent = "PMF pris en charge — le deauth peut échouer selon le client.";
        pmfBanner.classList.remove("hidden");
      } else {
        pmfBanner.classList.add("hidden");
      }
    }
  }

  function setTileActive(tile, on, badgeText) {
    if (!tile) return;
    tile.setAttribute("data-active", on ? "true" : "false");
    tile.classList.toggle("ring-2", on);
    tile.classList.toggle("ring-primary-container", on);
    tile.classList.toggle("horizon-halo-cyan", on);
    const badge = tile.querySelector(".status-badge");
    if (badge) {
      badge.textContent = on ? (badgeText || "ACTIF") : "PRÊT";
      // Nettoie les teintes de la maquette (tertiaire/secondaire) avant d'appliquer l'état.
      badge.classList.remove("bg-tertiary-container/20", "text-tertiary", "font-semibold",
        "bg-secondary-container", "text-on-secondary-container", "bg-surface-container", "text-on-surface-variant");
      badge.classList.add(on ? "bg-secondary-container" : "bg-surface-container",
        on ? "text-on-secondary-container" : "text-on-surface-variant");
    }
  }

  function updateLive(root) {
    const live = root.querySelector("#live-indicator");
    if (live) live.textContent = (wifi.deauthOn || wifi.handshakeOn || wifi.beaconOn || wifi.authfloodOn) ? "EN COURS" : "EN ATTENTE";
  }

  async function releaseMonitorIfIdle() {
    if (!wifi.deauthOn && !wifi.handshakeOn && !wifi.beaconOn && !wifi.authfloodOn) { try { await invoke("monitor_off"); } catch (_) {} }
  }

  async function toggleDeauth(root, el) {
    if (!wifi.target) { toast("Sélectionnez une cible dans le Scanner"); return; }
    if (wifi.deauthOn) {
      try { await invoke("deauth_stop"); } catch (_) {}
      wifi.deauthOn = false; setTileActive(el, false); updateLive(root); releaseMonitorIfIdle();
      return;
    }
    try {
      if (!wifi.deauthUnlisten) {
        wifi.deauthUnlisten = listen("nsdeck-deauth", (ev) => {
          wifi.sent = ev.payload.sent;
          const c = root.querySelector("#packet-counter");
          if (c) c.textContent = wifi.sent.toLocaleString("fr-FR");
        });
      }
      setTileActive(el, true, "DÉMARRAGE");
      toast("Mode moniteur + injection… (~15 s)");
      // Le deauth broadcast remplace tout deauth client en cours (session unique).
      wifi.deauthClient = null; setClientDeauthUi(root, null);
      await invoke("deauth_start", { bssid: wifi.target.bssid, client: null, channel: wifi.target.channel });
      wifi.deauthOn = true; setTileActive(el, true, "ACTIF"); updateLive(root);
    } catch (e) {
      setTileActive(el, false); toast(`Deauth : ${e}`);
    }
  }

  async function toggleHandshake(root, el) {
    if (!wifi.target) { toast("Sélectionnez une cible dans le Scanner"); return; }
    if (wifi.handshakeOn) {
      try { await invoke("capture_stop"); } catch (_) {}
      wifi.handshakeOn = false; setTileActive(el, false); updateLive(root); releaseMonitorIfIdle();
      return;
    }
    try {
      if (!wifi.capConsole) {
        wifi.capConsole = listen("nsdeck-capture", (ev) => countEapol(root, ev.payload));
      }
      // F1a — PMKID live : un EAPOL M1 vu pendant la capture suggère un PMKID (à confirmer
      // à l'export F3, seul endroit où il est réellement extrait).
      if (!wifi.pmkidLiveUnlisten) {
        wifi.pmkidLiveUnlisten = listen("nsdeck-pmkid", (ev) => {
          const status = root.querySelector("#pmkid-status");
          if (status) status.textContent = `${ev.payload.seen} M1 vu(s) en direct — export F3 pour confirmer le PMKID.`;
        });
      }
      setTileActive(el, true, "DÉMARRAGE");
      await invoke("capture_start", { channel: wifi.target.channel });
      wifi.handshakeOn = true; setTileActive(el, true, "CAPTURE"); updateLive(root);
    } catch (e) {
      setTileActive(el, false); toast(`Handshake : ${e}`);
    }
  }

  // F4 (volet actif) — beacon flood (SSID aléatoires). Mode persistant (toggle), comme le
  // deauth : prend la radio tant qu'actif, canal de la cible si choisie sinon canal courant.
  async function toggleBeaconFlood(root, el) {
    if (wifi.beaconOn) {
      try { await invoke("beaconflood_stop"); } catch (_) {}
      wifi.beaconOn = false; setTileActive(el, false); updateLive(root); releaseMonitorIfIdle();
      return;
    }
    try {
      if (!wifi.beaconUnlisten) {
        wifi.beaconUnlisten = listen("nsdeck-beaconflood", (ev) => {
          const c = root.querySelector("#packet-counter");
          if (c) c.textContent = Number(ev.payload.sent || 0).toLocaleString("fr-FR");
        });
      }
      const channel = (wifi.target && wifi.target.channel) || wifi.channel;
      setTileActive(el, true, "DÉMARRAGE");
      toast("Mode moniteur + injection… (~15 s)");
      await invoke("beaconflood_start", { channel });
      wifi.beaconOn = true; setTileActive(el, true, "ACTIF"); updateLive(root);
    } catch (e) {
      setTileActive(el, false); toast(`Beacon flood : ${e}`);
    }
  }

  // F4 (volet actif, suite) — auth flood (équivalent mdk4 a). Mode persistant (toggle),
  // même schéma que le beacon flood : vise le BSSID courant, prend la radio tant qu'actif.
  async function toggleAuthFlood(root, el) {
    if (wifi.authfloodOn) {
      try { await invoke("mdk_auth_flood_stop"); } catch (_) {}
      wifi.authfloodOn = false; setTileActive(el, false); updateLive(root); releaseMonitorIfIdle();
      return;
    }
    if (!wifi.target) { toast("Sélectionnez une cible dans le Scanner"); return; }
    try {
      if (!wifi.authfloodUnlisten) {
        wifi.authfloodUnlisten = listen("nsdeck-authflood", (ev) => {
          const c = root.querySelector("#packet-counter");
          if (c) c.textContent = Number(ev.payload.sent || 0).toLocaleString("fr-FR");
        });
      }
      setTileActive(el, true, "DÉMARRAGE");
      toast("Mode moniteur + injection… (~15 s)");
      await invoke("mdk_auth_flood_start", { bssid: wifi.target.bssid, channel: wifi.target.channel });
      wifi.authfloodOn = true; setTileActive(el, true, "ACTIF"); updateLive(root);
    } catch (e) {
      setTileActive(el, false); toast(`Auth flood : ${e}`);
    }
  }

  // F4 (volet actif, suite) — brute de SSID caché (équivalent mdk4 p). Action ponctuelle
  // (pas un toggle persistant) : envoie toute la wordlist puis s'arrête d'elle-même.
  function wireSsidBrute(root) {
    const btn = root.querySelector("#ssidbrute-start-btn");
    const status = root.querySelector("#ssidbrute-status");
    const wordlistEl = root.querySelector("#ssidbrute-wordlist");
    if (!btn || btn.dataset.wired) return;
    btn.dataset.wired = "1";
    btn.addEventListener("click", async () => {
      if (!wifi.target) { toast("Sélectionnez une cible dans le Scanner"); return; }
      const wordlist = (wordlistEl && wordlistEl.value || "")
        .split("\n").map((s) => s.trim()).filter(Boolean);
      if (!wordlist.length) { toast("Entrez au moins un SSID candidat"); return; }
      btn.disabled = true;
      if (status) status.textContent = "Envoi…";
      try {
        const sent = await invoke("mdk_probe_brute", { bssid: wifi.target.bssid, wordlist });
        if (status) status.textContent = `${sent} requêtes envoyées.`;
        toast("Brute de SSID lancée — vérifiez la capture handshake.");
      } catch (error) {
        if (status) status.textContent = "";
        toast(`Brute de SSID impossible : ${error}`);
      } finally {
        btn.disabled = false;
      }
    });
  }

  function countEapol(root, payload) {
    const pkts = payload.packets || [];
    pkts.forEach((p) => { if (classifyProto(p).filter === "EAPOL") wifi.eapol += 1; });
    const hs = root.querySelector("#handshake-status");
    if (hs) hs.textContent = `${wifi.eapol} EAPOL`;
  }

  async function emergencyStopAll(root) {
    try { await invoke("deauth_stop"); } catch (_) {}
    try { await invoke("capture_stop"); } catch (_) {}
    try { await invoke("beaconflood_stop"); } catch (_) {}
    try { await invoke("mdk_stop"); } catch (_) {}
    try { await invoke("monitor_off"); } catch (_) {}
    wifi.deauthOn = false; wifi.handshakeOn = false; wifi.beaconOn = false; wifi.authfloodOn = false; wifi.deauthClient = null;
    root.querySelectorAll(".module-tile").forEach((t) => setTileActive(t, false));
    setClientDeauthUi(root, null);
    updateLive(root);
    toast("Arrêt d'urgence : injection et capture stoppées");
  }

  // Émission BLE locale bornée (advertising spoof). bt_advertise s'auto-arrête
  // après `secs` : action one-shot, pas un toggle persistant. N'abaisse jamais hci0.
  async function toggleBtle(root, el) {
    if (wifi.btleOn) { toast("Émission BLE déjà en cours…"); return; }
    wifi.btleOn = true;
    try {
      setTileActive(el, true, "ÉMISSION");
      updateLive(root);
      await invoke("bt_advertise", { secs: 5 });
      toast("Advertising BLE émis (~5 s, auto-stop)");
    } catch (e) {
      toast(`BTLE : ${e}`);
    } finally {
      wifi.btleOn = false;
      setTileActive(el, false);
      updateLive(root);
    }
  }

  // Handlers inline de la maquette console (onclick="toggleModule(...)").
  window.toggleModule = function (el, kind) {
    const root = viewEl;
    if (kind === "deauth") return toggleDeauth(root, el);
    if (kind === "handshake") return toggleHandshake(root, el);
    if (kind === "btle") return toggleBtle(root, el);
    if (kind === "beacon") return toggleBeaconFlood(root, el);
    if (kind === "authflood") return toggleAuthFlood(root, el);
    setTileActive(el, false);
    toast("Module « " + kind + " » : à venir");
  };
  window.emergencyStop = function () { emergencyStopAll(viewEl); };

  // ---- Delegation globale des clics ----
  document.addEventListener("click", (e) => {
    const themeBtn = e.target.closest('[data-action="theme"], #btn-theme');
    if (themeBtn) { e.preventDefault(); toggleTheme(); return; }
    const routeEl = e.target.closest("[data-route]");
    if (routeEl) { e.preventDefault(); navigate(routeEl.getAttribute("data-route")); }
  });

  // ---- Pont Tauri : smoke-test back-end (niveau 0) ----
  async function pingBackend() {
    try {
      const invoke = window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke;
      if (!invoke) { console.info("[NSDeck] Hors Tauri (navigateur) — pont back-end indisponible."); return; }
      const msg = await invoke("ping");
      console.info("[NSDeck] back-end:", msg);
    } catch (e) {
      console.warn("[NSDeck] ping back-end a echoue:", e);
    }
  }

  // ---- Boot ----
  // ---------- Rotation auto (accéléromètre IMU) ----------
  // L'UI suit la tenue de la console : lecture périodique de `orientation`
  // (0/90/180/270°, -1 = à plat/indéterminé). Zone morte matérielle + hystérésis
  // de 2 lectures pour éviter toute bascule intempestive.
  const ROT_KEY = "nsdeck.autorotate";
  const ROT = { on: true, cur: 0, pending: null, hits: 0, timer: null };

  function autorotateEnabled() {
    try { return localStorage.getItem(ROT_KEY) !== "0"; } catch (_) { return true; }
  }
  function applyRotation(deg) {
    ROT.cur = deg;
    const portrait = deg === 90 || deg === 270;
    const scale = portrait ? 720 / 1280 : 1; // le paysage 16:9 réduit pour tenir en portrait
    const b = document.body;
    b.style.transformOrigin = "center center";
    b.style.transform = deg ? `rotate(${deg}deg)${scale !== 1 ? ` scale(${scale})` : ""}` : "";
  }
  async function pollOrientation() {
    if (!ROT.on) return;
    let deg;
    try { deg = await invoke("orientation"); } catch (_) { return; }
    if (typeof deg !== "number" || deg < 0) { ROT.pending = null; ROT.hits = 0; return; }
    if (deg === ROT.cur) { ROT.pending = null; ROT.hits = 0; return; }
    if (deg === ROT.pending) ROT.hits += 1; else { ROT.pending = deg; ROT.hits = 1; }
    if (ROT.hits >= 2) { applyRotation(deg); ROT.pending = null; ROT.hits = 0; }
  }
  function startRotation() {
    ROT.on = autorotateEnabled();
    if (ROT.timer) { clearInterval(ROT.timer); ROT.timer = null; }
    if (!ROT.on) { applyRotation(0); return; }
    ROT.timer = setInterval(pollOrientation, 800);
    pollOrientation();
  }
  function setAutorotate(on) {
    try { localStorage.setItem(ROT_KEY, on ? "1" : "0"); } catch (_) {}
    startRotation();
  }

  (async function boot() {
    let route = routeFromHash();
    if (!location.hash) {
      try { const v = await invoke("get_last_view"); if (v && VIEWS.includes(v)) route = v; } catch (_) {}
    }
    navigate(route, { push: false });
    pingBackend();
    startRotation();
  })();
})();
