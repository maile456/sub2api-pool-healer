# Sub2API Pool Healer

> 纯协议并发版 **Sub2API 号池自愈 & OpenAI Codex 2FA 自动重登工作台**：聚焦 **号池同步诊断 → 401/异常 2FA 重登并原地覆写 Sub2API 凭证（`apply-oauth-credentials`）→ 后台自动巡检 → 本地 OAuth 获取 & 导出**，零浏览器依赖。

## 核心特性

- **Sub2API 号池同步与精准健康分拣**
  - 一键拉取 Sub2API 全量 OpenAI OAuth 账号（`GET /api/v1/admin/accounts?platform=openai&type=oauth`），按邮箱/`chatgpt_account_id` 自动匹配本地 `邮箱----密码----2FA` 底料；
  - 智能区分 **Token 失效需重登（401 / `invalid_grant` / `token_expired`）** 与 **临时 429 限流（`rate_limited`）**，避免误重登限流账号，并明确标出「缺 2FA 底料」的在池账号。
- **三通道纯协议 OAuth + 原地自愈（无 Playwright / Chromium 依赖）**
  - **原地重登自愈模式（`heal_sub2`）**：走 `curl_cffi` TLS 指纹 + Sentinel PoW 协议重登拿新 `refresh_token` / `access_token` / `id_token`，调用官方 `POST /api/v1/admin/accounts/:id/apply-oauth-credentials` 原地覆盖已有账号凭证（保留原有并发、优先级、分组与配额，自动清错并失效旧 Token 缓存），按需恢复 `schedulable=true` 并自动触发 `POST /api/v1/admin/accounts/:id/test` SSE 测活；
  - **后台定时自动巡检（`SUB2_AUTO_PATROL`）**：定期同步 Sub2 号池，自动将处于 401/异常且配齐 2FA 的账号加入自愈队列（带单号 15 分钟失败冷却防死循环）；
  - **导入新号 · 自动枚举全付费空间建池（`onboard_all`）**：支持直接导入全新 `邮箱----密码----2FA`（自动绕过 `SUB2_POOL_ONLY` 限制），一次登录枚举该账号名下**全部付费工作空间**（自动排除 Free 个人空间），逐空间提取独立 Codex OAuth 凭证并批量创建/关联入库 Sub2API（遇 `HTTP 409` 自动关联已有账号并同步多分组，支持 REST `POST /api/accounts/onboard`）；
  - **新建推入 Sub2API（`sub2`）** / **本地 PKCE OAuth（`local`）** / **1 秒刷新 Token（`refresh`）**。
- **精细筛选与防重导出**
  - 顶部号池看板：`全部号池`、`401 / 待重登`（高亮可自愈数）、`Sub2 健康池`、`缺 2FA 底料`、`本地待入池` + `429 限流` / `已有 OAuth` / `需手机验证` / `执行异常` / `未导出`；
  - 支持直接复制与导出 `sub2api-data` 批量导入 JSON、Codex `auth.json` 数组、纯 `refresh_token`、`access_token`、账密 2FA 与对账单 CSV。
- **代理池 & 内置二跳链式代理**：403 CF 脏出口自动冷却、并发探活、单进程多线程二跳转发。

## 快速开始

```bash
pip install -r requirements.txt
cp .env.example .env
python app.py --host 127.0.0.1 --port 5030
```

打开 `http://127.0.0.1:5030` 即可使用。
