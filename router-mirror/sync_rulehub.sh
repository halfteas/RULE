#!/bin/sh
# 华硕梅林路由器 RuleHub 极简本地镜像同步脚本（仅作备用兜底）
# 提示：仅作为极简手工备用脚本，完整插件请另行本地部署管理。
# 用法：
#   1. 上传到路由器 /jffs/scripts/sync_rulehub.sh 并 chmod +x
#   2. 已预填你的仓库 halfteas/RULE（如需修改请调整下方 GITHUB_REPO）
#   3. 手动同步：sh /jffs/scripts/sync_rulehub.sh
#   4. 同步并启动本地 HTTP 镜像服务：sh /jffs/scripts/sync_rulehub.sh --serve
#   5. 加入定时任务（每天 06:30）：cru a rulehub_sync "30 6 * * * sh /jffs/scripts/sync_rulehub.sh"

set -u

GITHUB_REPO="${GITHUB_REPO:-halfteas/RULE}"
BRANCH="${BRANCH:-main}"
BASE_DIR="${BASE_DIR:-/opt/rulehub}"
HTTP_PORT="${HTTP_PORT:-18767}"

RAW_BASE="https://raw.githubusercontent.com/${GITHUB_REPO}/${BRANCH}/dist"
CDN_CF_BASE="https://testingcf.jsdelivr.net/gh/${GITHUB_REPO}@${BRANCH}/dist"
CDN_FASTLY_BASE="https://fastly.jsdelivr.net/gh/${GITHUB_REPO}@${BRANCH}/dist"

DIST_DIR="${BASE_DIR}/dist"
STAGE_DIR="${BASE_DIR}/.staging"
LOG_TAG="RuleHubMirror"

log() {
  echo "[$(date '+%Y-%m-%d %H:%M:%S')] [${LOG_TAG}] $1"
  command -v logger >/dev/null 2>&1 && logger -t "$LOG_TAG" "$1"
}

fetch_file() {
  rel_path="$1"
  out_file="$2"
  for base in "$RAW_BASE" "$CDN_CF_BASE" "$CDN_FASTLY_BASE"; do
    url="${base}/${rel_path}"
    if curl -fsSL --connect-timeout 8 --max-time 30 "$url" -o "$out_file"; then
      # 基础校验：非空且不能是 HTML 错误页
      if [ -s "$out_file" ] && ! head -n 1 "$out_file" | grep -qi '^<!doctype' && ! head -n 1 "$out_file" | grep -qi '^<html'; then
        return 0
      fi
    fi
  done
  return 1
}

find_busybox() {
  for cand in /opt/bin/busybox /bin/busybox; do
    [ -x "$cand" ] && { echo "$cand"; return 0; }
  done
  command -v busybox 2>/dev/null || return 1
}

start_httpd() {
  if [ ! -d "$DIST_DIR" ]; then
    log "dist 目录不存在，跳过启动 busybox httpd"
    return 1
  fi
  if ps | grep -v grep | grep -q "httpd -p ${HTTP_PORT} -h"; then
    log "busybox httpd 已在端口 ${HTTP_PORT} 运行"
    return 0
  fi
  BB="$(find_busybox)"
  if [ -n "$BB" ]; then
    "$BB" httpd -p "$HTTP_PORT" -h "$DIST_DIR"
    log "已启动 busybox httpd: http://192.168.50.1:${HTTP_PORT}/ （Tailscale 同样可访问）"
  else
    log "未找到 busybox，请确认固件或 Entware 已安装"
    return 1
  fi
}

sync_rules() {
  if [ -z "$GITHUB_REPO" ]; then
    log "请先设置 GITHUB_REPO 为你的真实仓库地址！"
    exit 1
  fi

  rm -rf "$STAGE_DIR"
  mkdir -p "${STAGE_DIR}/surge" "${STAGE_DIR}/mihomo" "$DIST_DIR"

  if ! fetch_file "manifest_checksums.txt" "${STAGE_DIR}/manifest_checksums.txt"; then
    log "无法拉取 manifest_checksums.txt（raw 与 testingcf/fastly jsDelivr 均失败），保留上次正常镜像"
    rm -rf "$STAGE_DIR"
    exit 1
  fi

  fetch_file "status.json" "${STAGE_DIR}/status.json" || true

  ok_count=0
  fail_count=0

  while read -r sha rel_path; do
    [ -z "$rel_path" ] && continue
    target="${STAGE_DIR}/${rel_path}"
    mkdir -p "$(dirname "$target")"
    if fetch_file "$rel_path" "$target"; then
      if command -v sha256sum >/dev/null 2>&1; then
        actual=$(sha256sum "$target" | awk '{print $1}')
        if [ "$actual" != "$sha" ]; then
          log "SHA256 校验失败: ${rel_path}"
          fail_count=$((fail_count + 1))
          continue
        fi
      fi
      ok_count=$((ok_count + 1))
    else
      log "下载失败: ${rel_path}"
      fail_count=$((fail_count + 1))
    fi
  done < "${STAGE_DIR}/manifest_checksums.txt"

  if [ "$fail_count" -gt 0 ] || [ "$ok_count" -eq 0 ]; then
    log "同步存在失败项（成功=${ok_count} 失败=${fail_count}），熔断保护已触发：保留旧镜像！"
    rm -rf "$STAGE_DIR"
    exit 1
  fi

  # 原子替换（先备份旧版，再切新版）
  rm -rf "${BASE_DIR}/dist.prev"
  if [ -d "$DIST_DIR" ]; then
    mv "$DIST_DIR" "${BASE_DIR}/dist.prev"
  fi
  mv "$STAGE_DIR" "$DIST_DIR"
  log "镜像同步成功！共校验更新 ${ok_count} 个文件"
}

case "${1:-}" in
  --serve)
    sync_rules
    start_httpd
    ;;
  --serve-only)
    start_httpd
    ;;
  *)
    sync_rules
    ;;
esac
