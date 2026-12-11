# Codex OAuth Porter

> 纯协议并发版 OpenAI Codex OAuth 重登 & Sub2API 推送台：专注 **账密 2FA 重登 → 获取本地 OAuth（`refresh_token` / `access_token` / `id_token`）或直推 Sub2API 入池 → 导出管理**，零浏览器依赖。

## 核心特性

- **双通道 OAuth 重登（纯协议，无 Playwright / Chromium 依赖）**
  - **本地 PKCE 模式（`local`）**：生成 PKCE `code_verifier` / `code_challenge`，走 `curl_cffi` TLS 指纹 + Sentinel PoW 协议登录 → 拦截 `localhost:1455/auth/callback` → `/oauth/token` 换取完整 **`refresh_token` + `access_token` + `id_token`** 并自动解析 `chatgpt_account_id` 与订阅套餐（`PLUS` / `FREE`）。
  - **直推 Sub2API 模式（`sub2`）**：对接 Sub2API Admin 接口（`/api/v1/admin/openai/generate-auth-url` + `/api/v1/admin/openai/create-from-oauth`），纯协议登录后直接创建入池。
  - **1 秒刷新 Token（`refresh`）**：利用本地保存的 `refresh_token` 直接调 `/oauth/token` 极速续期。
- **精细筛选与防重导出**
  - 顶部 5 大筛选卡：`全部库存`、`待授权`、`已有 OAuth`、`已推 Sub2API`、`未导出库` + 右侧 `Plus 账号` / `Free 账号` / `需手机验证` / `异常`；
  - 支持直接复制与导出 `sub2api-data` 批量导入 JSON、Codex `auth.json` 数组、纯 `refresh_token`、`access_token`、账密 2FA 与对账单 CSV。
- **代理池 & 内置二跳链式代理**：403 CF 脏出口自动冷却、并发探活、单进程多线程二跳转发。

## 快速开始

```bash
pip install -r requirements.txt
cp .env.example .env
python app.py --host 127.0.0.1 --port 5030
```

打开 `http://127.0.0.1:5030` 即可使用。
