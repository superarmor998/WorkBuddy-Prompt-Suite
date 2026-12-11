## 改动内容

<!-- 用两三句话说明这个 PR 做了什么。 -->

## 关联 issue

<!-- Closes #123 / Refs #456 -->

## 改动范围

- [ ] `client/` 业务逻辑
- [ ] `client/original-ui/` 界面 / 样式
- [ ] 完整性清单（`client/attest.mjs`）
- [ ] 源码绊线（`client/guard.mjs` 的 `SOURCE_TRIPWIRES`）
- [ ] 状态平面 / 账本（`client/ledger.mjs`、`client/state.mjs`）
- [ ] 文档（`README.md` / `README.en.md`）

## 自检

- [ ] `node client/main.mjs --doctor` 全部通过
- [ ] `node client/main.mjs --status` 状态为正常
- [ ] 若改动了 `client/` 或 `shared/`：已确认完整性清单与绊线同步更新

## 注意事项

改动 `client/`、`shared/` 下任一文件会让内置清单失配，启动即进入只读降级；
调整安全常量时必须同步更新 `SOURCE_TRIPWIRES`，否则绊线会判定为被放宽。
