# PQVault

[English](./README.md) | **中文** | [日本語](./README.ja.md)

一个离线配对的单文件 HTML 加密套件，融合了**长期密钥认证 + 临时抗量子前向保密通信（文本 + 隐藏文件名的文件加密）+ 上下文绑定防 AI 诈骗通话核验**。

运行 `pnpm pair` 会一次生成配对的两份独立离线 HTML（如 `dist/alice.html` 和 `dist/bob.html`），内嵌同一把 256 位随机身份密钥 $K$ 并预设相反方向（`A` / `B`）。在线下（U 盘 / AirDrop）把对方的 HTML 交接一次后，即可在完全不可靠的互联网上自由进行抗量子保密通信。

## 安全架构（`pqvault-v1`）

全部密码学原语采用经安全审计的零依赖纯 JS 库 `@noble/*`，**不依赖 `crypto.subtle`**，因此直接以 `file://` 离线打开即可兼容桌面与移动端所有现代浏览器（Safari / iOS / Android / Chrome / Firefox / Edge）：

- **长期共享密钥 $K$（256 位 PSK）— 专注身份认证**：
  - 分别内嵌于配对的两份 HTML，并固定相反方向（`A` 与 `B`），从根源杜绝反射攻击。
  - 每次会话自动生成的临时公钥都会经 $K$ 做带方向的 `HMAC-SHA256` 认证（`PQVAULT KEY`），粘贴对方公钥后自动验真，彻底防掉包。
- **临时抗量子密钥（`X-Wing`：`X25519 + ML-KEM-768`）— 实现前向保密**：
  - 每次打开页面在内存中现生现用，不可导出，换新密钥或关闭页面即清零。
  - 每条文本与每个文件都通过 `HKDF-SHA256` 将临时 `X-Wing` 共享秘密与 $K$ 混合（`ss_xwing || K`，绑定 KEM 密文、接收方公钥、方向与类型），再用 `AES-256-GCM` 加密并将完整包头作为 AAD 认证。
  - **前向保密**：哪怕多年后某一方的 HTML 文件（含 $K$）不慎泄露，历史截获的密文和 `.enc` 文件也**无法被解开**，因为对应的临时 X-Wing 私钥早在关闭标签页时就已销毁。
- **隐藏原文件名的文件加密**：
  - 将 `[文件名长度 || UTF-8 原文件名 || 文件字节]` 整体打包进 `AES-256-GCM` 密文，下载为随机混淆名（`pqv-xxxxxxxx.enc`），绝不泄露敏感文件名；
  - 解密时自动验真并还原出原始文件名（内置路径穿越清洗保护）。
- **通话防伪核验（上下文绑定，抗 AI 变声与 0 延迟中继）**：
  - **会话核验码**：自动计算绑定双方临时公钥的 6 位 `HMAC-SHA256(K, pkA || pkB)`。
  - **通话挑战码**：输入双方口头约定的随机数或具体事项摘要（例如 `"50000-8841"`），实时算出带方向的 `A → B` 和 `B → A` 两组 6 位核验码，彻底抵御 AI 换声换脸、反射攻击与两头同步中继。
- **浏览器侧加固**：严格 CSP `default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';`、无打字竞态的防抖双向同步、不写 `localStorage` / `Cookie`、内置英/中/日三语自动识别、自动跟随系统深浅色模式。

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
