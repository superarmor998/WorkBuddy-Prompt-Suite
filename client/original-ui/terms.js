(function() {
  const $ = (id) => document.getElementById(id);
  const token = document.querySelector('meta[name="console-token"]')?.content || "";
  const body = $("terms-body");
  const hint = $("scroll-hint");
  const wrap = $("check-wrap");
  const agree = $("agree");
  const confirm = $("confirm");
  const error = $("error");
  let unlocked = false;
  async function load() {
    try {
      const res = await fetch("/api/terms/state", {
        headers: { "x-console-token": token, accept: "application/json" }
      });
      const data = await res.json().catch(() => ({}));
      $("terms-version").textContent = data.version || "—";
      body.textContent = data.text || "使用条款读取失败，请联系管理员。";
      if (body.scrollHeight <= body.clientHeight + 8) unlock();
    } catch (e) {
      body.textContent = "使用条款读取失败：" + e.message;
    }
  }
  function unlock() {
    if (unlocked) return;
    unlocked = true;
    agree.disabled = false;
    wrap.classList.add("ready");
    hint.textContent = "已读完，可以勾选确认。";
    hint.classList.add("done");
  }
  body.addEventListener("scroll", () => {
    if (body.scrollTop + body.clientHeight >= body.scrollHeight - 8) unlock();
  });
  agree.addEventListener("change", () => {
    confirm.disabled = !agree.checked;
  });
  $("terms-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!agree.checked) {
      error.textContent = "请先勾选确认";
      return;
    }
    confirm.disabled = true;
    confirm.textContent = "正在进入…";
    try {
      const res = await fetch("/api/terms/ack", {
        method: "POST",
        headers: {
          "x-console-token": token,
          "content-type": "application/json",
          accept: "application/json"
        },
        body: JSON.stringify({ confirmation: "我已经了解服务条款内容" })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || data.acked === false) throw new Error(data.error || "确认失败");
      location.href = "/";
    } catch (e) {
      error.textContent = e.message;
      confirm.disabled = false;
      confirm.textContent = "确认进入控制台";
    }
  });
  load();
})();
