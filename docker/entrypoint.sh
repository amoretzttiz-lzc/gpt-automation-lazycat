#!/bin/sh
# 启动准备：把各可变点位 symlink 到 /lzcapp/var（懒猫持久化目录），
# 然后交给 supervisord 拉起面板（8765）与 paycore（8787）。
set -eu

VAR=/lzcapp/var/gpt-automation
PANEL=/opt/outlook-register
ENGINE=/opt/register-engine-main
REFUND=/opt/support_refund
PAYCORE=/opt/paycore

mkdir -p "$VAR/panel/logs" "$VAR/panel/grt_runs" "$VAR/engine/runtime" \
         "$VAR/engine-config" "$VAR/refund" "$VAR/paycore/data" \
         "$VAR/paycore/logs" "$VAR/paycore/run" "$VAR/logs"

# link_persist <容器内路径> <持久化相对路径>
# 若容器内是已存在的普通文件/目录，先迁移到持久区再建 symlink；
# 若已是 symlink 则跳过（幂等，容器重启不重复迁移）。
link_persist() {
    src="$1"
    dst="$VAR/$2"
    if [ -L "$src" ]; then
        return 0
    fi
    mkdir -p "$(dirname "$dst")"
    if [ -e "$src" ]; then
        if [ -d "$src" ]; then
            # 合并镜像内已有内容到持久区（持久区优先保留）
            cp -an "$src/." "$dst/" 2>/dev/null || true
            rm -rf "$src"
        elif [ ! -e "$dst" ]; then
            mv "$src" "$dst"
        else
            rm -f "$src"
        fi
    fi
    ln -sfn "$dst" "$src"
}

# 面板：数据库、日志、运行产物、退款任务队列
link_persist "$PANEL/webui/webui.db" panel/webui.db
link_persist "$PANEL/webui/webui-account-2.db" panel/webui-account-2.db
link_persist "$PANEL/webui/logs" panel/logs
link_persist "$PANEL/webui/grt_runs" panel/grt_runs
link_persist "$PANEL/webui/refund_jobs.json" panel/refund_jobs.json
link_persist "$PANEL/logs" panel/app-logs

# 注册引擎：账号库与配置
link_persist "$ENGINE/runtime" engine/runtime

# 退款引擎：cookies 与 .env 配置（含 AI Key / 代理，用户可在面板外维护）
link_persist "$REFUND/cookies" refund/cookies
if [ ! -e "$REFUND/.env" ]; then
    if [ -f "$REFUND/.env.example" ]; then
        cp "$REFUND/.env.example" "$VAR/refund/.env"
        chmod 600 "$VAR/refund/.env"
    fi
fi
ln -sfn "$VAR/refund/.env" "$REFUND/.env"

# paycore 数据走环境变量（PAYCORE_DATA/LOGS/RUN），无需 symlink。

# 引擎首次初始化配置（幂等：已有配置则跳过）。
# 必须在 entrypoint 层导出 ENGINE_REGISTER_CONFIG_DIR，
# 否则 --init-config 会写进容器内 /root/.config（升级即丢）。
export ENGINE_REGISTER_CONFIG_DIR="$VAR/engine-config"
if [ ! -f "$VAR/engine-config/runtime.json" ]; then
    (cd "$ENGINE" && /opt/grt-venv/bin/python -m sms_tool --init-config) \
        >/dev/null 2>&1 || echo "[entrypoint] sms_tool --init-config 失败（可忽略，引擎会按需生成）"
fi

exec /usr/bin/supervisord -c /etc/supervisor/supervisord.conf
