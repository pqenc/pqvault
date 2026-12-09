# PQVault

[English](./README.md) | **中文** | [日本語](./README.ja.md)

一个离线配对的单文件 HTML 加密套件，融合了 **一次 X-Wing 后量子握手（前向保密）**、**极短 `PQV2:` AES-256-GCM 密文与隐藏文件名文件加密**，以及 **双模式防 AI 诈骗通话核验（开箱即看 30 秒双向 TOTP + 上下文绑定挑战码）**。

运行 `pnpm pair` 会一次生成配对的两份独立离线 HTML（如 `dist/alice.html` 和 `dist/bob.html`），内嵌同一把 256 位随机身份密钥 $K$ 并预设相反方向（`A` / `B`）。在线下（U 盘 / AirDrop）把对方的 HTML 交接一次后，即可在完全不可靠的互联网上自由通信。

## 安全架构（`pqvault-v2`）

全部密码学原语采用经安全审计的零依赖纯 JS 库 `@noble/*`，**不依赖 `crypto.subtle`**，直接以 `file://` 离线打开即可兼容桌面与移动端所有现代浏览器（Safari / iOS / Android / Chrome / Firefox / Edge）：

- **一次 1-RTT 后量子认证握手（`X-Wing` + 身份密钥 $K$）**：
  - 任意一方发起：复制 `PQVAULT HELLO`（约 1.6 KB）发给对方；对方粘贴后自动用 $K$ 验真、完成 `X-Wing` 封装并生成绑定本次握手的 `PQVAULT REPLY`（约 1.5 KB）发回。
  - 双方在内存中派生出方向独立的 256 位临时会话密钥（`keyAtoB` / `keyBtoA`）和 6 位会话核验码（`SAS`），彻底防伪造、防反射、防跨会话重放。
- **极短前向保密密文（`PQV2:...`）与隐藏原文件名的文件加密**：
  - 握手完成后，后续所有文字和文件都直接用内存临时会话密钥走 `AES-256-GCM`：短消息密文从 ~1,580 字符暴降到 **约 65 字符**，且**完整保留抗量子前向保密**（关闭网页即销毁内存会话密钥，多年后即使 HTML 和 $K$ 泄露也解不开历史记录）。
  - 文件加密将 `[文件名长度 || UTF-8 原文件名 || 文件字节]` 整体加密，下载为随机混淆名（`pqv-xxxxxxxx.enc`），解密时自动校验并还原原文件名（带路径穿越清洗）。
- **双模式通话防伪核验**：
  - **开箱 30 秒双向 TOTP**：一打开页面即自动显示带方向的 `A → B` 与 `B → A` 两组 6 位动态码，每秒倒计时刷新，随时防 AI 变声与反射攻击；
  - **上下文绑定挑战码（防两头串线中继）**：在输入框填入双方口头约定的随机挑战词或具体事项摘要（如 `"50000-8841"`），两组 6 位码立即切换为绑定该具体事项的挑战码，彻底防死 0 延迟两头中继。
- **浏览器侧加固**：严格 CSP `default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';`、无打字竞态防抖同步、不写 `localStorage` / `Cookie`、英/中/日三语自动识别、自动跟随系统深浅色模式。

## 快速开始

环境要求：Node `>= 26`、pnpm `>= 12`。

```bash
pnpm install
pnpm test       # 运行单元测试
pnpm typecheck  # TypeScript 类型检查

# 生成一对配对的离线 HTML（默认输出 dist/alice.html 与 dist/bob.html）
pnpm pair

# 自定义双方名称和输出目录
pnpm pair -- --a Alice --b Bob --out ./my-pair
```

> **重要安全提醒**：生成的配对 `.html` 文件内嵌了你们的长期共享身份密钥 $K$。请仅通过线下方式（U 盘 / AirDrop）将对方的 HTML 交接给本人，并仅保存在本地离线目录，**切勿上传或同步到 iCloud / OneDrive / 网盘**。
