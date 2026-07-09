# ============================================================
#  build_in_cangjie — 开发容器
#  ============================================================
#
#  构建: docker build -t build-in-cangjie .
#  运行: docker run --rm -it -v $(pwd):/workspace -v $CANGJIE_HOME:/opt/cangjie build-in-cangjie
#
#  仓颉 SDK 需要从 Huawei 开发者官网下载:
#    https://developer.huawei.com/consumer/cn/cangjie/
#  下载后挂载: -v /path/to/cangjie-sdk:/opt/cangjie
#
#  环境变量:
#    CANGJIE_HOME=/opt/cangjie      仓颉 SDK 安装路径
#    CJC_JSON_LOG=1                  启用 JSON 结构化日志 (可选)
#
# ============================================================

FROM ubuntu:24.04

LABEL org.opencontainers.image.title="build_in_cangjie"
LABEL org.opencontainers.image.description="仓颉编译智能工作站 - 开发容器"
LABEL org.opencontainers.image.version="12.2.0"
LABEL org.opencontainers.image.source="https://atomgit.com/CodexBai/build_in_cangjie"

# 防止交互式提示
ENV DEBIAN_FRONTEND=noninteractive

# ================================================================
#  系统依赖
# ================================================================
RUN apt-get update -y && apt-get install -y --no-install-recommends \
    curl \
    wget \
    git \
    ca-certificates \
    build-essential \
    cmake \
    pkg-config \
    libssl-dev \
    zlib1g-dev \
    vim \
    tree \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# ================================================================
#  Python 3.9+ (pip + pytest + pyyaml) — ubuntu:24.04 apt 源即 3.12, 满足最低 + 推荐
# ================================================================
RUN apt-get update -y && apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    python3-venv \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

RUN pip3 install --no-cache-dir --upgrade pip \
    && pip3 install --no-cache-dir pytest pyyaml

# ================================================================
#  仓颉 SDK 环境 (由用户挂载或预装)
# ================================================================
ENV CANGJIE_HOME=/opt/cangjie
ENV PATH="${CANGJIE_HOME}/bin:${PATH}"
ENV LD_LIBRARY_PATH="${CANGJIE_HOME}/lib:${LD_LIBRARY_PATH}"

# SDK 路径占位 (挂载后生效)
RUN mkdir -p /opt/cangjie/bin /opt/cangjie/lib /opt/cangjie/include

# ================================================================
#  工作目录
# ================================================================
WORKDIR /workspace

# ================================================================
#  入口: 验证环境 + 运行测试
# ================================================================
COPY scripts/docker-entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["verify"]
