# 🛡️ WorkBuddy Prompt Suite

> **WorkBuddy 本地提示词配置与工作台工具** —— 四层提示词编排、本地 Web 控制台、
> 自检与隔离、内核存档、单目标作业工具箱，全部在本机运行。

![WorkBuddy Prompt Suite](app-icon.png)

---

## 📦 仓库内容

本仓库只包含**客户端源码**（零第三方运行时依赖，可直接用 Node.js 跑起来）：

```
├─ client/                        # 客户端核心（Node.js ESM）
│  ├─ main.mjs                    # 入口：预检 → 完整性 → 控制台 → watchdog
│  ├─ console-server.mjs          # 本地 HTTP 服务（页面 / 条款 / 业务 API）
│  ├─ guard.mjs / antidebug.mjs   # 完整性校验 / 锁定 / 反调试预检
│  ├─ terms-gate.mjs / terms.mjs  # 条款闸门 / 条款正文与版本
│  ├─ attest.mjs                  # 内置完整性清单（38 项 SHA-256）
│  ├─ state.mjs / runtime.mjs / config.mjs  # 状态目录 / 运行形态 / 常量
│  ├─ business/                   # 业务编排
│  │  ├─ injector.mjs             #   四层提示词注入 / 备份 / 还原
│  │  ├─ control.mjs              #   事件、扫描隔离、内核存档、自检
│  │  ├─ jobs.mjs                 #   任务队列（并发 3、进度、取消）
│  │  ├─ scanner*.mjs             #   端口 / 目录 / 组件 / 注入 / 本机检查
│  │  ├─ report.mjs               #   Markdown / JSON 报告
│  │  └─ http-util.mjs / bus.mjs / config.mjs
│  └─ original-ui/                # 页面、样式与交互（index / terms / toolbox）
├─ shared/                        # 共享库
│  ├─ crypto.mjs                  # canonicalJson / 哈希 / 原子读写
│  └─ tray.mjs                    # 系统托盘
├─ assets/qq-group.jpg            # 交流群二维码
├─ start-console.cmd              # Windows 一键源码直跑
├─ package.json                   # 客户端包定义（无运行时依赖）
└─ app-icon.png                   # 应用图标
```

**单文件 exe** 请直接到 [Releases](../../releases) 下载，无需安装、无需 Node.js。

---

## 🚀 快速开始

### 方式一：下载 exe（推荐）

到 [Releases](../../releases) 下载 `WorkBuddyPromptSuite-v0.1.0.exe`，双击运行。
浏览器会自动打开控制台 `http://127.0.0.1:7813`。

### 方式二：源码直跑

要求：**Node.js ≥ 22.5**，Windows 10/11。

```cmd
双击 start-console.cmd
```

或命令行：

```bash
node client/main.mjs              # 启动控制台（自动开浏览器）
node client/main.mjs --status     # 只打印状态，不启动服务
node client/main.mjs --port 7899  # 指定端口
node client/main.mjs --no-browser # 不自动开浏览器
```

客户端**没有任何第三方运行时依赖**，不需要 `npm install` 就能跑。

---

## ✨ 功能

| 模块 | 说明 |
|---|---|
| 🧩 **配置编排** | 把「身份 / 规则 / 记忆 / 操作者画像」四层提示词按固定顺序写入 WorkBuddy 数据目录，支持计划预览、备份、还原 |
| 🖥️ **本地控制台** | 托盘 + 浏览器 UI，仅监听 `127.0.0.1:7813`，带 token 鉴权与同源校验 |
| 🧹 **自检与隔离** | 四层文件存在性与特征核对；扫描外部配置覆盖项，支持隔离与还原 |
| 🗂️ **内核存档** | 规则 / 记忆 / SOUL 存档、两版差异对比、按存档还原 |
| 🧰 **作业工具箱** | 单目标作业：端口、目录、组件识别、弱口令、注入检测、PE 分析等；后台任务队列（并发 3），可导出 Markdown / JSON |
| 🚧 **条款闸门** | 条款正文滚动到底部才解锁勾选；每次启动都需重新确认，未确认时业务操作一律不可用 |
| 🛡️ **本地防护** | 启动完整性清单校验、watchdog 巡检、反调试预检、strike 锁定 |
| 🔒 **零联网** | 不采集、不上报任何本机信息，全程无对外网络请求 |

---

## 🛡️ 本地防护

| 场景 | 防护 |
|---|---|
| 程序被篡改 | 启动时校验 38 项文件 SHA-256，任一不符即中止启动 |
| 运行时破坏 | watchdog 独立进程巡检，异常累计 strike 触发锁定 |
| 调试器分析 | 反调试预检（源码模式仅记录，exe 形态严格拦截） |
| 跨站请求 | 同源校验、token 鉴权、接口限流 |

本地控制台仅监听 `127.0.0.1`；状态目录为 `%LOCALAPPDATA%\WorkBuddy-Prompt-Suite`。

---

## 🔒 数据与联网

本工具全程在本机运行：

- 不采集、不上报任何本机信息，没有设备台账、没有统计、没有遥测。
- 没有任何对外网络请求；控制台仅监听 `127.0.0.1`。
- 只读写本机 WorkBuddy 数据目录与自身状态目录，不触碰其他路径。

---

## 📌 已知边界

- 本地防护只能提高成本，不能在数学上阻止运行时插桩或原生级修改。
- 源码模式下完整性清单按仓库文件校验，改动 `client/`、`shared/` 下任一文件会导致启动中止。
- 状态目录与 WorkBuddy 自身数据目录隔离，互不读写。

---

## ⚠️ 免责声明

本软件只用于个人学习、技术研究，以及你本人拥有处置权的环境。
开始使用即视为已接受 [`client/original-ui/disclaimer.md`](client/original-ui/disclaimer.md) 全部条款。

- **本地优先**：所有操作只在本机读写文件，控制台仅监听 `127.0.0.1`。
- **处置权自担**：使用前请自行确认对操作对象拥有处置权。
- **责任自负**：用途由使用者自行决定并承担相应责任，开发者不参与、不认可任何借本项目实施的不当行为。

---

## 💬 交流群

QQ 群：**AiTools交流群①（1136305796）** —— 问题反馈、版本发布、使用交流。

<p align="center">
  <img src="assets/qq-group.jpg" alt="AiTools交流群① 1136305796" width="360">
</p>
