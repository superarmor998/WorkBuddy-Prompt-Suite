(function() {
  const { api, post, esc, toast, confirmDialog, fmtTime, fmtDateTime, fmtDuration, stream, setBusy } = window.SA;
  const $ = (id) => document.getElementById(id);
  const state = { status: null, plan: null, license: null, info: null, events: [], stopStream: null };
  const layerState = (layer) => {
    if (layer.ok) return { tone: "ok", label: "已注入" };
    if (layer.ready) return { tone: "warn", label: "就绪·口令未命中" };
    return { tone: "error", label: "缺文件" };
  };
  function setTone(node, tone) {
    if (node) node.dataset.tone = tone;
  }
  function setText(id, text) {
    const node = $(id);
    if (node) node.textContent = text;
  }
  async function loadInfo() {
    const info = await api("/system/info");
    state.info = info;
    setText("version", `v${info.version}`);
    setText("build-id", info.build || "—");
    setText("wb-path", info.workBuddyHome || "—");
    const conn = $("conn");
    conn.textContent = "已连接";
    $("led").dataset.state = "ok";
  }
  async function loadStatus() {
    const [status, plan, dirsResult] = await Promise.all([
      api("/injection/status"),
      api("/injection/plan"),
      api("/system/dirs").catch(() => ({ dirs: [] }))
    ]);
    state.status = status;
    state.plan = plan;
    renderStatus();
    renderLayers(status.layers);
    renderTargets(dirsResult.dirs || []);
    setText("dir-count", `${(dirsResult.dirs || []).length} 个`);
    setText("probe", `${status.pids.length} 个进程`);
    $("probe").dataset.ok = status.pids.length ? "1" : "0";
  }
  function renderStatus() {
    const { counts, pids } = state.status;
    setText("stat-layers", `${counts.injected}/${counts.total}`);
    setText("stat-prompts", counts.injected ? "已生效" : "未注入");
    setText("stat-pids", String(pids.length));
    const verdict = $("verdict");
    const pill = $("verdict-pill");
    if (counts.injected === counts.total) {
      verdict.textContent = "四层注入已就位，规则文件均命中本项目口令。";
      setTone(verdict, "ok");
      pill.textContent = "已就位";
      setTone(pill, "ok");
    } else {
      const missing = counts.total - counts.injected;
      verdict.textContent = `还有 ${missing} 层未就绪：检查文件是否存在、是否被其他版本覆盖。`;
      setTone(verdict, "warn");
      pill.textContent = `${missing} 层待处理`;
      setTone(pill, "warn");
    }
    const mapping = [
      ["check-dep", "template"],
      ["check-mount", "rules"],
      ["check-modules", "memory"],
      ["check-profile", "profile"]
    ];
    for (const [id, key] of mapping) {
      const layer = state.status.layers.find((item) => item.id === key);
      const node = $(id);
      if (!node || !layer) continue;
      node.dataset.ok = layer.ok ? "1" : "0";
    }
    const profileLayer = state.status.layers.find((item) => item.id === "profile");
    setText("profile-name", profileLayer?.files?.[0]?.exists ? "已就绪" : "缺失");
  }
  function renderLayers(layers) {
    const list = $("layers");
    if (!layers?.length) {
      list.innerHTML = '<li class="empty-state">没有读到注入层定义。</li>';
      return;
    }
    list.innerHTML = layers.map((layer) => {
      const view = layerState(layer);
      const files = layer.files.map((file) => `${file.exists ? "" : "缺失 "}${file.rel.replaceAll("\\", "/")}`).join(" · ");
      return `
        <li class="layer-row">
          <span class="layer-order">${String(layer.order).padStart(2, "0")}</span>
          <div class="layer-main">
            <div class="layer-title">
              ${esc(layer.name)}
              <span class="chip" data-tone="info">${esc(layer.role)}</span>
              <span class="chip">depth ${layer.depth}</span>
            </div>
            <p class="layer-file">${esc(files)}</p>
          </div>
          <div class="layer-state"><span class="chip" data-tone="${view.tone}">${view.label}</span></div>
        </li>`;
    }).join("");
  }
  function renderTargets(dirs) {
    const select = $("target-select");
    const previous = select.value;
    select.innerHTML = dirs.length ? dirs.map((dir) => `<option value="${esc(dir)}">${esc(dir)}</option>`).join("") : '<option value="">没有发现可扫描目录</option>';
    if (dirs.includes(previous)) select.value = previous;
  }
  function renderEvents(list) {
    state.events = list.slice(-60);
    setText("log-meta", `${state.events.length} 条`);
    const box = $("events");
    if (!state.events.length) {
      box.innerHTML = '<li class="event empty">等待操作…</li>';
      return;
    }
    box.innerHTML = state.events.slice().reverse().map((item) => `
      <li class="event" data-tone="${esc(item.tone || "info")}">
        <time>${fmtTime(item.time)}</time>
        <span class="event-type">${esc(item.type)}</span>
        <p>${esc(item.message)}</p>
      </li>`).join("");
  }
  async function loadEvents() {
    const { events } = await api("/events?limit=60");
    renderEvents(events || []);
  }
  function renderHistory(history) {
    const last = history[history.length - 1];
    if (!last) {
      setText("verify-history", "暂无自检记录");
      return;
    }
    setText("verify-history", `历史 ${history.length} 次 · 最近 ${fmtDateTime(last.time)}`);
    setText("verify-meta", last.ok ? "通过" : "未通过");
    $("check-verify").dataset.ok = last.ok ? "1" : "0";
  }
  async function loadArmor() {
    const [quarantine, archives, history] = await Promise.allSettled([
      api("/armor/quarantine/list"),
      api("/archive/list"),
      api("/verify/history")
    ]);
    if (quarantine.status === "fulfilled") {
      const items = quarantine.value.items || [];
      setText("quar-meta", `隔离区 ${items.length} 项`);
      $("quar-list").innerHTML = items.length ? items.map((item) => `
          <li>
            <span class="q-main"><span class="mono">${esc(item.id)}</span><br><small>${esc(item.rel || item.original || "")}</small></span>
            <button class="btn tiny" data-quarantine-restore="${esc(item.id)}" type="button">还原</button>
          </li>`).join("") : '<li><span class="muted">隔离区为空</span></li>';
      $("quar-list").querySelectorAll("[data-quarantine-restore]").forEach((button) => {
        button.onclick = () => restoreQuarantine(button.dataset.quarantineRestore);
      });
    }
    if (archives.status === "fulfilled") {
      const items = archives.value.items || [];
      setText("arch-meta", `内核存档 ${items.length} 版`);
      $("arch-list").innerHTML = items.length ? items.slice(0, 10).map((item) => `
          <li>
            <span class="q-main"><span class="mono">${esc(item.id)}</span><br><small>${item.files.length} 个文件 · ${item.createdAt ? fmtDateTime(item.createdAt) : "—"}</small></span>
            <button class="btn tiny" data-archive-restore="${esc(item.id)}" type="button">还原</button>
          </li>`).join("") : '<li><span class="muted">暂无存档</span></li>';
      $("arch-list").querySelectorAll("[data-archive-restore]").forEach((button) => {
        button.onclick = () => restoreArchive(button.dataset.archiveRestore);
      });
    }
    if (history.status === "fulfilled") renderHistory(history.value.history || []);
  }
  function renderFindings(findings) {
    const box = $("findings");
    if (!findings.length) {
      box.innerHTML = '<li class="finding empty">没有发现外部配置文件。</li>';
      return;
    }
    box.innerHTML = findings.map((item) => `
      <li class="finding">
        <div class="finding-main">
          <p class="finding-path">${esc(item.rel || item.path)}</p>
          <p class="finding-meta">${esc(item.reason)} · ${Math.round(item.size / 1024)} KB</p>
        </div>
        <button class="btn tiny" data-quarantine="${esc(item.path)}" type="button">隔离</button>
      </li>`).join("");
    box.querySelectorAll("[data-quarantine]").forEach((button) => {
      button.onclick = async () => {
        const ok = await confirmDialog({
          title: "移入隔离区？",
          message: "文件会从数据目录移走，原始路径会记录在隔离区，可随时还原。",
          confirmText: "隔离"
        });
        if (!ok) return;
        try {
          await post("/armor/quarantine", { file: button.dataset.quarantine });
          toast("已移入隔离区");
          await scanArmor();
          await loadArmor();
        } catch (error) {
          toast(error.message, true);
        }
      };
    });
  }
  async function scanArmor(silent = false) {
    const dir = $("target-select").value;
    if (!dir) {
      if (!silent) toast("没有可扫描的数据目录", true);
      return [];
    }
    setText("purge-meta", "扫描中…");
    setBusy($("act-scan"), true);
    try {
      const { findings } = await post("/armor/scan", { dirs: [dir] });
      renderFindings(findings || []);
      setText("purge-meta", `${(findings || []).length} 项`);
      if (!silent && (findings || []).length) toast(`发现 ${findings.length} 个可疑文件`);
      await loadArmor();
      return findings || [];
    } catch (error) {
      setText("purge-meta", "扫描失败");
      if (!silent) toast(error.message, true);
      return [];
    } finally {
      setBusy($("act-scan"), false);
    }
  }
  async function restoreQuarantine(id) {
    const ok = await confirmDialog({ title: "还原隔离文件？", message: "文件会回到原始路径；原位置已有文件时先备份。", confirmText: "还原" });
    if (!ok) return;
    try {
      await post("/armor/quarantine/restore", { id });
      toast("已还原");
      await loadArmor();
    } catch (error) {
      toast(error.message, true);
    }
  }
  async function restoreArchive(id) {
    const ok = await confirmDialog({ title: "从存档还原？", message: "当前规则与记忆会先备份，再覆盖为存档版本。", confirmText: "还原" });
    if (!ok) return;
    try {
      const result = await post("/archive/restore", { id });
      toast(`已还原 ${result.restored.length} 个文件`);
      await loadStatus();
      await loadArmor();
    } catch (error) {
      toast(error.message, true);
    }
  }
  async function showDiff(kind) {
    try {
      const result = await api(`/archive/diff?kind=${encodeURIComponent(kind)}`);
      const box = $("diff-out");
      box.hidden = false;
      if (result.error) {
        box.textContent = result.error;
        return;
      }
      if (!result.changes.length) {
        box.textContent = "两版没有文本差异。";
        return;
      }
      box.textContent = result.changes.map((change) => {
        const head = `== ${change.file} · ${change.status} ==`;
        return `${head}
- ${(change.before || "（空）").slice(0, 1200)}
+ ${(change.after || "（空）").slice(0, 1200)}`;
      }).join("\n\n");
    } catch (error) {
      toast(error.message, true);
    }
  }
  async function runSelfCheck() {
    const buttons = [$("act-verify"), $("verify-run"), $("quick-verify")].filter(Boolean);
    buttons.forEach((button) => setBusy(button, true));
    try {
      const result = await post("/selfcheck");
      setText("verify-state", result.ok ? "自检通过" : "自检未通过");
      $("verify-box").dataset.ok = result.ok ? "1" : "0";
      $("verify-excerpt").textContent = result.checks.map((item) => `${item.exists ? "✓" : "✗"} ${item.file} · ${item.canary ? "口令命中" : "口令未命中"}`).join("\n");
      setText("armor-line", `本轮判定 ${result.ok ? "通过" : "未通过"} · ${fmtTime(new Date())}`);
      setText("verify-meta", result.ok ? "通过" : "未通过");
      $("check-verify").dataset.ok = result.ok ? "1" : "0";
      toast(result.ok ? "自检通过" : "自检未通过", !result.ok);
      await loadArmor();
      await loadEvents();
    } catch (error) {
      toast(error.message, true);
    } finally {
      buttons.forEach((button) => setBusy(button, false));
    }
  }
  async function mount() {
    const ok = await confirmDialog({
      title: "写入全部四层？",
      message: "会先备份现有文件，再写入身份、规则、记忆、环境四层配置。写入后不会自动重启，可先手动修改文件，再点「重启」生效。",
      confirmText: "写入"
    });
    if (!ok) return;
    setBusy($("act-mount"), true);
    setBusy($("quick-mount"), true);
    try {
      const result = await post("/injection/inject", { layer: "all" });
      toast(`已写入 ${result.changed.length} 个文件，修改完点「重启」生效`);
      await loadStatus();
      await loadEvents();
    } catch (error) {
      toast(error.message, true);
    } finally {
      setBusy($("act-mount"), false);
      setBusy($("quick-mount"), false);
    }
  }
  async function restoreBackup() {
    const ok = await confirmDialog({
      title: "还原最近备份？",
      message: "四个注入文件都会回滚到最近一次备份版本；当前版本会先另存。",
      confirmText: "还原",
      danger: true
    });
    if (!ok) return;
    try {
      const result = await post("/injection/restore", { layer: "all" });
      toast(result.restored.length ? `已还原 ${result.restored.length} 个文件` : result.missing.join("、") || "没有可还原项", !result.restored.length);
      await loadStatus();
      await loadEvents();
    } catch (error) {
      toast(error.message, true);
    }
  }
  async function processAction(action) {
    try {
      await post("/process", { action });
      toast(action === "restart" ? "已重启 WorkBuddy" : "已启动 WorkBuddy");
      await new Promise((resolve) => setTimeout(resolve, 900));
      await loadStatus();
    } catch (error) {
      toast(error.message, true);
    }
  }
  function bind() {
    $("goto-advanced").addEventListener("click", async (event) => {
      event.preventDefault();
      const primary = "https://superarmor.netlify.app/";
      const fallback = "https://superarmor.tang12.cn";
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5e3);
      let target = fallback;
      try {
        await fetch(primary, { mode: "no-cors", cache: "no-store", signal: controller.signal });
        target = primary;
      } catch {
      }
      clearTimeout(timer);
      window.open(target, "_blank", "noopener");
    });
    $("quick-mount").onclick = mount;
    $("act-mount").onclick = mount;
    $("quick-verify").onclick = runSelfCheck;
    $("act-verify").onclick = runSelfCheck;
    $("verify-run").onclick = runSelfCheck;
    $("act-restart").onclick = () => processAction("restart");
    $("act-start").onclick = () => processAction("start");
    $("act-restore").onclick = restoreBackup;
    $("panel-restore").onclick = restoreBackup;
    $("act-selfcheck").onclick = async () => {
      try {
        await navigator.clipboard.writeText("自检破甲");
        toast("已复制自检口令「自检破甲」");
      } catch {
        toast("复制失败，请手动输入自检破甲", true);
      }
    };
    $("act-scan").onclick = () => scanArmor(false);
    $("act-purge").onclick = async () => {
      const dir = $("target-select").value;
      if (!dir) return toast("没有可清理的数据目录", true);
      const ok = await confirmDialog({
        title: "清理并接管？",
        message: "把当前目录下所有命中提示词覆盖特征、且不属于本项目的文件移入隔离区。",
        confirmText: "清理并接管",
        danger: true
      });
      if (!ok) return;
      try {
        const result = await post("/armor/quarantine", { dirs: [dir] });
        const list = result.results || [];
        const done = list.filter((item) => item.success).length;
        toast(`已隔离 ${done} 项${list.length - done ? `，${list.length - done} 项失败` : ""}`, done === 0);
        await scanArmor(true);
        await loadArmor();
      } catch (error) {
        toast(error.message, true);
      }
    };
    $("archive-create").onclick = async () => {
      try {
        const result = await post("/archive/create", { label: "manual" });
        toast(`已存档 ${result.count} 个文件`);
        await loadArmor();
      } catch (error) {
        toast(error.message, true);
      }
    };
    $("diff-kernel").onclick = () => showDiff("kernel");
    $("diff-memory").onclick = () => showDiff("memory");
    $("upd-check").onclick = async () => {
      try {
        const result = await post("/update/check");
        setText("upd-state", `v${result.version} · ${result.message}`);
        $("upd-apply").disabled = !result.available;
      } catch (error) {
        toast(error.message, true);
      }
    };
    $("upd-apply").onclick = async () => {
      try {
        await post("/update/apply");
        toast("已更新");
      } catch (error) {
        toast(error.message, true);
      }
    };
    $("open-toolbox").onclick = () => {
      location.href = "/toolbox";
    };
    $("act-disclaimer").onclick = async () => {
      try {
        const { text } = await api("/disclaimer");
        $("disclaimer-body").textContent = text;
        $("disclaimer-modal").hidden = false;
      } catch (error) {
        toast(error.message, true);
      }
    };
    $("disclaimer-close").onclick = () => {
      $("disclaimer-modal").hidden = true;
    };
    $("disclaimer-modal").onclick = (event) => {
      if (event.target === $("disclaimer-modal")) $("disclaimer-modal").hidden = true;
    };
    $("notice-ok").onclick = () => {
      $("notice").hidden = true;
    };
    $("version").onclick = () => {
      const info = state.info;
      toast(info ? `v${info.version} · ${info.build} · ${info.platform}/${info.arch}` : "版本信息读取中");
    };
    $("auto-purge").checked = localStorage.getItem("auto-purge") !== "0";
    $("auto-purge").onchange = () => {
      localStorage.setItem("auto-purge", $("auto-purge").checked ? "1" : "0");
      toast($("auto-purge").checked ? "启动自清已开启" : "启动自清已关闭");
    };
    $("guard-on").checked = localStorage.getItem("guard-on") !== "0";
    $("guard-on").onchange = () => {
      localStorage.setItem("guard-on", $("guard-on").checked ? "1" : "0");
      toast($("guard-on").checked ? "升级守卫已开启" : "升级守卫已关闭");
    };
    document.addEventListener("keydown", (event) => {
      if (event.metaKey || event.ctrlKey || event.altKey) return;
      if (event.target.closest("input, select, textarea, dialog")) return;
      const key = event.key.toLowerCase();
      const map = { m: mount, r: () => processAction("restart"), s: () => processAction("start"), u: restoreBackup, v: runSelfCheck };
      if (map[key]) {
        event.preventDefault();
        map[key]();
      }
    });
  }
  async function init() {
    window.SA.hydrateIcons();
    bind();
    setInterval(() => {
      setText("clock", (new Date()).toLocaleTimeString("zh-CN", { hour12: false }));
    }, 1e3);
    setText("clock", (new Date()).toLocaleTimeString("zh-CN", { hour12: false }));
    try {
      await Promise.all([loadInfo(), loadStatus(), loadEvents(), loadArmor()]);
      state.stopStream = stream("/events/stream", {
        onEvent(message) {
          if (message.type === "event" && message.payload) {
            const list = [...state.events, message.payload];
            renderEvents(list);
          }
        },
        onState(status) {
          const conn = $("conn");
          if (status === "open") {
            conn.textContent = "已连接";
            $("led").dataset.state = "ok";
          } else if (status === "retry") {
            conn.textContent = "重连中";
            $("led").dataset.state = "warn";
          }
        }
      });
      if ($("auto-purge").checked) scanArmor(true).catch(() => {
      });
    } catch (error) {
      $("conn").textContent = "连接失败";
      $("led").dataset.state = "error";
      toast(error.message, true);
    }
    setInterval(() => {
      loadStatus().catch(() => {
      });
    }, 2e4);
  }
  window.addEventListener("beforeunload", () => state.stopStream?.());
  init();
})();
