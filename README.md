# gpt-automation-lazycat

[awesdfr/gpt-automation](https://github.com/awesdfr/gpt-automation)（GPT 全流程注册机）的懒猫微服 LPK 封装。

## 架构

单容器（`python:3.12-slim-bookworm`）+ supervisord，复刻上游 `deploy.sh` 的 `/opt` 布局：

| 组件 | 路径 | 端口 | 说明 |
| --- | --- | --- | --- |
| 面板（主应用） | `/opt/outlook-register` | 8765 | FastAPI + Vue3（前端已预构建于 `webui/static`） |
| PayCore 控制台 | `/opt/paycore` | 8787 | 支付后端，经 `paycore-<subdomain>.<盒子域>` 子域访问 |
| 注册引擎 | `/opt/register-engine-main` | -（子进程） | 面板以 `/opt/grt-venv/bin/python -m sms_tool` 调用 |
| 退款引擎 | `/opt/support_refund` | -（子进程） | cookies 目录硬编码于源码，必须同容器 |

## 持久化（/lzcapp/var）

`entrypoint.sh` 将各可变点位 symlink 到 `/lzcapp/var/gpt-automation/`：

- 面板：`webui.db`、`webui-account-2.db`、`logs/`、`grt_runs/`、`refund_jobs.json`
- 引擎：`runtime/`（accounts.sqlite3）、`engine-config/`（`ENGINE_REGISTER_CONFIG_DIR`）
- 退款：`cookies/`、`.env`（AI Key / 代理配置）
- PayCore：`data/`、`logs/`、`run/`（经 `PAYCORE_DATA/LOGS/RUN` 环境变量）

## 构建与部署

```bash
lzc-cli project build -o dist/gpt-automation.lpk   # 或 project release
lzc-cli app install dist/gpt-automation.lpk
```

## 上游同步

上游源码 vendored 于 `docker/upstream/`（基线 commit `d0aa5fb`）。
升级时重新克隆上游、覆盖四个目录并重建镜像即可。
