# 贡献指南

感谢参与。本仓库只包含**客户端源码**，零第三方运行时依赖。

## 环境

- Windows 10 / 11，x64
- Node.js ≥ 22.5
- 不需要 `npm install`

```bash
node client/main.mjs            # 启动控制台
node client/main.mjs --status   # 只看状态
node client/main.mjs --doctor   # 环境诊断
```

## 必须知道的三件事

### 1. 完整性清单

`client/attest.mjs` 内置了 `client/` 与 `shared/` 下全部受保护文件的 SHA-256。
改动其中任一文件都会让清单失配，启动即进入**只读降级**（读接口可用、写接口 403）。

清单本身可以被重算，所以另设**源码绊线**作为第二道：`client/guard.mjs` 的
`SOURCE_TRIPWIRES` 钉住 11 个文件 32 处关键调用与安全常量。放宽这些常量而不更新绊线，
会被判定为「防护被削弱」。

### 2. 换行符

`.gitattributes` 对 `client/`、`shared/`、`assets/` 强制 `-text`（按原字节入库）。
请**不要**用会改写行尾的编辑器设置或 Git 配置处理这些目录，否则克隆后清单失配。
根目录的 `.md` / `.json` 不受影响。

### 3. 状态目录

本机状态在 `%LOCALAPPDATA%\WorkBuddy-Prompt-Suite`，与 WorkBuddy 自身数据目录隔离。
调试时可以直接整个删掉重新绑定，但**不要**把状态目录提交进仓库。

## 提交规范

- 一个 PR 只做一件事。
- 提交信息用祈使句：`fix: 修掉 …` / `feat: 增加 …` / `docs: 补充 …`。
- 界面改动请附截图。
- 涉及防护逻辑的改动请在 PR 描述里写清楚攻击面变化。

## 什么会被拒绝

- 引入第三方运行时依赖。
- 增加任何对外网络请求、统计或上报逻辑。
- 放宽安全常量而不更新绊线。
- 把构建产物（exe、`node_modules/`）提交进仓库。

## 报告问题

- 功能 bug / 建议：提 issue，用模板。
- 用法疑问：Discussions。
- 安全问题：按 [SECURITY.md](SECURITY.md) 私下报告，**不要**公开提 issue。
