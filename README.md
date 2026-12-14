# jenkins-cf-cookie-sync

轻量级 **Cloudflare Access Cookie / Service Token 监控与 Jenkins 同步服务**（零第三方 Python 依赖 + 内置官方 `cloudflared`），通过 Docker Compose 部署在 VPS 上：

- **24/7 定时巡检与过期预警**：每 30 分钟校验 `CF_Authorization` JWT 剩余有效期并探活目标应用，临期（默认 `< 4 小时`）或失效时自动推送 Webhook 告警。
- **官方 `cloudflared access login` 远程 5 秒续期**：在手机或任意电脑打开面板点击「发起 Cloudflare 官方登录」，完成官方浏览器授权后，VPS 容器自动接收最新 `CF_Authorization` 并同步更新至 Jenkins Secret Text 凭据（无需本地电脑开机或安装工具）。
- **直接粘贴 Cookie & 一键写入 Service Token**：支持手动贴 Cookie 校验同步，也支持配置永久有效的 Cloudflare Zero Trust Service Token（`CF-Access-Client-Id` / `CF-Access-Client-Secret`）。

## 快速部署

```bash
cp .env.example .env
chmod 600 .env
# 编辑 .env 填入 Jenkins 与目标应用配置
docker compose up -d --build
```

## 运行单元测试

```bash
python3 -m unittest -v test_app
```
