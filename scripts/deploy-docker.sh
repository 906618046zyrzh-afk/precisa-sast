#!/usr/bin/env bash
# Precisa SAST — VPS Docker 一键傻瓜式部署脚本
# 用法 1（远程一键）：curl -fsSL https://raw.githubusercontent.com/906618046zyrzh-afk/precisa-sast/main/scripts/deploy-docker.sh | bash
# 用法 2（指定目录）：bash deploy-docker.sh --repo-dir /data/repos --port 8080
set -euo pipefail

REPO_URL="${PRECISA_REPO_URL:-https://github.com/906618046zyrzh-afk/precisa-sast.git}"
INSTALL_DIR="${PRECISA_INSTALL_DIR:-/opt/precisa-sast}"
REPO_DIR="${TARGET_REPO_PATH:-/data/repos}"
REPORTS_DIR="${PRECISA_REPORTS_DIR:-/data/precisa-reports}"
PORT="${PRECISA_PORT:-8080}"
CONTAINER_NAME="precisa-web"
IMAGE_NAME="precisa-sast:latest"
AI_BASE_URL="${PRECISA_AI_BASE_URL:-}"
AI_API_KEY="${PRECISA_AI_API_KEY:-}"
AI_MODEL="${PRECISA_AI_MODEL:-}"
NON_INTERACTIVE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo-dir)    REPO_DIR="$2"; shift 2 ;;
    --reports-dir) REPORTS_DIR="$2"; shift 2 ;;
    --install-dir) INSTALL_DIR="$2"; shift 2 ;;
    --port)        PORT="$2"; shift 2 ;;
    --ai-base-url) AI_BASE_URL="$2"; shift 2 ;;
    --ai-key)      AI_API_KEY="$2"; shift 2 ;;
    --ai-model)    AI_MODEL="$2"; shift 2 ;;
    -y|--yes)      NON_INTERACTIVE=1; shift ;;
    -h|--help)
      echo "Usage: bash deploy-docker.sh [--repo-dir /data/repos] [--port 8080] [--reports-dir /data/precisa-reports] [-y]"
      exit 0
      ;;
    *) echo "[!] 未知参数: $1"; exit 1 ;;
  esac
done

echo "========================================================"
echo "  Precisa 精盾 SAST · VPS Docker 一键傻瓜式部署"
echo "========================================================"

# 1. 检查 Docker
if ! command -v docker >/dev/null 2>&1; then
  echo "[!] 未检测到 Docker，请先执行以下命令安装 Docker 后重试："
  echo "    curl -fsSL https://get.docker.com | sh && systemctl enable --now docker"
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  echo "[!] Docker 服务未启动或当前用户无权限，请尝试: sudo systemctl start docker"
  exit 1
fi

# 2. 交互式确认关键参数（如果是在终端运行且未传 -y，一路回车即可用默认值）
if [[ "$NON_INTERACTIVE" -eq 0 && -t 0 ]]; then
  read -r -p "待扫描宿主机代码/APK/IPA 根目录 [默认: ${REPO_DIR}]: " inp || true
  [[ -n "${inp:-}" ]] && REPO_DIR="$inp"
  read -r -p "Web 控制台与 API 监听端口 [默认: ${PORT}]: " inp || true
  [[ -n "${inp:-}" ]] && PORT="$inp"
  read -r -p "扫描报告输出目录 [默认: ${REPORTS_DIR}]: " inp || true
  [[ -n "${inp:-}" ]] && REPORTS_DIR="$inp"
fi

# 3. 准备源码目录（若当前就在 precisa 仓库内则直接用当前目录，否则自动 clone/pull）
if [[ -f "./Dockerfile" && -d "./precisa" ]]; then
  SRC_DIR="$(pwd)"
  echo "[1/5] 检测到当前目录为 Precisa 源码仓库: ${SRC_DIR}"
else
  echo "[1/5] 拉取/更新 Precisa 源码至 ${INSTALL_DIR} ..."
  if [[ -d "${INSTALL_DIR}/.git" ]]; then
    git -C "${INSTALL_DIR}" pull --ff-only
  else
    mkdir -p "$(dirname "${INSTALL_DIR}")"
    git clone --depth 1 "${REPO_URL}" "${INSTALL_DIR}"
  fi
  SRC_DIR="${INSTALL_DIR}"
fi

# 4. 准备宿主机挂载目录并确保容器可读
echo "[2/5] 初始化宿主机目录: ${REPO_DIR} (只读挂载) 与 ${REPORTS_DIR} ..."
mkdir -p "${REPO_DIR}" "${REPORTS_DIR}"
chmod -R a+rX "${REPO_DIR}" 2>/dev/null || true
chmod -R a+rwX "${REPORTS_DIR}" 2>/dev/null || true

# 5. 构建 Docker 镜像
echo "[3/5] 构建 Docker 镜像 (${IMAGE_NAME}) ..."
docker build -t "${IMAGE_NAME}" "${SRC_DIR}"

# 6. 启动常驻 Web 控制台 + API 容器
echo "[4/5] 启动容器 ${CONTAINER_NAME} (端口 ${PORT} -> 8080) ..."
docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true

ENV_ARGS=()
[[ -n "${AI_BASE_URL}" ]] && ENV_ARGS+=(-e "PRECISA_AI_BASE_URL=${AI_BASE_URL}")
[[ -n "${AI_API_KEY}"  ]] && ENV_ARGS+=(-e "PRECISA_AI_API_KEY=${AI_API_KEY}")
[[ -n "${AI_MODEL}"    ]] && ENV_ARGS+=(-e "PRECISA_AI_MODEL=${AI_MODEL}")

docker run -d \
  --name "${CONTAINER_NAME}" \
  --restart unless-stopped \
  -p "${PORT}:8080" \
  -v "${REPO_DIR}:/workspace:ro" \
  -v "${REPORTS_DIR}:/reports" \
  "${ENV_ARGS[@]}" \
  "${IMAGE_NAME}" \
  serve --host 0.0.0.0 --port 8080 --root /workspace >/dev/null

# 7. 安装宿主机快捷命令行工具 precisa-scan（直接扫宿主机目录或 APK/IPA）
echo "[5/5] 安装快捷命令 precisa-scan 并校验健康状态 ..."
HELPER_PATH="/usr/local/bin/precisa-scan"
if [[ -w "/usr/local/bin" || "$(id -u)" -eq 0 ]]; then
  cat > "${HELPER_PATH}" <<EOF
#!/usr/bin/env bash
# 快捷扫描宿主机 ${REPO_DIR} 下的任意代码目录、APK 或 IPA
# 用法: precisa-scan my-java-repo --full-chain
#       precisa-scan app.apk --format n8n --exit-zero
set -euo pipefail
if [[ \$# -lt 1 ]]; then
  echo "用法: precisa-scan <相对 ${REPO_DIR} 的目录或文件> [precisa scan 附加参数...]"
  echo "示例: precisa-scan order-service --full-chain --surface"
  echo "示例: precisa-scan app.apk --format json"
  exit 1
fi
TARGET="\$1"
shift
docker run --rm \\
  -v "${REPO_DIR}:/workspace:ro" \\
  -v "${REPORTS_DIR}:/reports" \\
  -e PRECISA_AI_API_KEY="\${PRECISA_AI_API_KEY:-}" \\
  -e PRECISA_AI_BASE_URL="\${PRECISA_AI_BASE_URL:-}" \\
  -e PRECISA_AI_MODEL="\${PRECISA_AI_MODEL:-}" \\
  "${IMAGE_NAME}" scan "/workspace/\${TARGET#/}" "\$@"
EOF
  chmod +x "${HELPER_PATH}"
fi

# 等待健康检查就绪
OK=0
for _ in $(seq 1 15); do
  if curl -fsS "http://127.0.0.1:${PORT}/api/health" >/dev/null 2>&1; then
    OK=1
    break
  fi
  sleep 1
done

HOST_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || echo '127.0.0.1')"
echo ""
echo "========================================================"
if [[ "$OK" -eq 1 ]]; then
  echo "  ✅ Precisa SAST 部署成功并已通过健康检查！"
else
  echo "  ⚠️ 容器已启动，请用 docker logs ${CONTAINER_NAME} 查看启动日志"
fi
echo "========================================================"
echo "  Web 控制台 : http://${HOST_IP}:${PORT}"
echo "  宿主机代码 : ${REPO_DIR}  ---> 容器内 /workspace (只读)"
echo "  报告目录   : ${REPORTS_DIR}"
echo ""
echo "  常用命令示例（直接把代码/APK/IPA 放到 ${REPO_DIR} 即可）："
echo "    1) 扫描仓库  : precisa-scan my-repo --full-chain --surface"
echo "    2) 扫描 APK  : precisa-scan app.apk --format json"
echo "    3) 扫描 IPA  : precisa-scan app.ipa --format json"
echo "    4) n8n 模式  : precisa-scan my-repo --format n8n --exit-zero"
echo "    5) 查看日志  : docker logs -f ${CONTAINER_NAME}"
echo "========================================================"
