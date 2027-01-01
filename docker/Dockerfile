FROM python:3.12-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TZ=Asia/Shanghai \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates tzdata libgcc-s1 curl supervisor \
    && rm -rf /var/lib/apt/lists/*

# 上游源码（vendored @ awesdfr/gpt-automation d0aa5fb）
COPY upstream/ /opt/src/

# 复刻上游 deploy.sh 的 /opt 布局，保持所有硬编码默认路径可用
RUN cp -a /opt/src/outlook-register /opt/outlook-register \
    && cp -a /opt/src/support_refund /opt/support_refund \
    && cp -a /opt/src/register-engine-main /opt/register-engine-main \
    && cp -a /opt/src/paycore /opt/paycore \
    && rm -rf /opt/src

# 三套 venv：注册引擎 / 面板 / 支付后端（全部有预编译 wheel，无需系统库）
RUN python -m venv /opt/grt-venv \
    && /opt/grt-venv/bin/pip install -q --upgrade pip \
    && /opt/grt-venv/bin/pip install -q -r /opt/register-engine-main/requirements.txt \
       -c /opt/register-engine-main/constraints.txt

RUN python -m venv /opt/outlook-register/.venv \
    && /opt/outlook-register/.venv/bin/pip install -q --upgrade pip \
    && /opt/outlook-register/.venv/bin/pip install -q -r /opt/outlook-register/requirements.txt

RUN python -m venv /opt/paycore/venv \
    && /opt/paycore/venv/bin/pip install -q --upgrade pip \
    && /opt/paycore/venv/bin/pip install -q -r /opt/paycore/requirements.txt

RUN mkdir -p /opt/outlook-register/logs \
             /opt/outlook-register/webui/logs \
             /opt/outlook-register/webui/grt_runs \
             /opt/register-engine-main/runtime \
             /opt/support_refund/cookies \
             /opt/paycore/data /opt/paycore/logs /opt/paycore/run \
    && chmod 700 /opt/support_refund/cookies \
    && chmod +x /opt/register-engine-main/sms_tool/sentinel/runtime/libsentinel_vm.so \
    && find /opt -name "*.pyc" -delete

COPY supervisord.conf /etc/supervisor/supervisord.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 8765 8787

ENTRYPOINT ["/entrypoint.sh"]
