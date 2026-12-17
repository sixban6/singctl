set -e
REPO_URL='{{.RepoURL}}'
if ! command -v singctl >/dev/null 2>&1; then
  ARCH=$(uname -m)
  case "$ARCH" in
    x86_64|amd64) BASE="singctl-linux-amd64" ;;
    aarch64|arm64) BASE="singctl-linux-arm64" ;;
    *) echo "Unsupported arch: $ARCH" >&2; exit 1 ;;
  esac
  TMPD=$(mktemp -d)
  curl -fsSL "${REPO_URL}/releases/latest/download/checksums.txt" -o "${TMPD}/checksums.txt" || true
  PKG="${BASE}.tar.xz"
  if ! curl -fsSL "${REPO_URL}/releases/latest/download/${PKG}" -o "${TMPD}/${PKG}"; then
    PKG="${BASE}.tar.gz"
    curl -fsSL "${REPO_URL}/releases/latest/download/${PKG}" -o "${TMPD}/${PKG}"
  fi
  if [ -s "${TMPD}/checksums.txt" ] && command -v sha256sum >/dev/null 2>&1; then
    EXPECTED=$(grep "  ${PKG}$" "${TMPD}/checksums.txt" | awk '{print $1}')
    ACTUAL=$(sha256sum "${TMPD}/${PKG}" | awk '{print $1}')
    if [ -n "$EXPECTED" ] && [ "$EXPECTED" != "$ACTUAL" ]; then
      rm -rf "${TMPD}"
      echo "SHA256 verification failed for ${PKG}" >&2
      exit 1
    fi
  fi
  case "${PKG}" in
    *.tar.xz)
      if ! command -v xz >/dev/null 2>&1 && ! command -v unxz >/dev/null 2>&1; then
        if command -v apt-get >/dev/null 2>&1; then
          apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq xz-utils >/dev/null 2>&1 || true
        elif command -v dnf >/dev/null 2>&1; then
          dnf install -y -q xz >/dev/null 2>&1 || true
        elif command -v yum >/dev/null 2>&1; then
          yum install -y -q xz >/dev/null 2>&1 || true
        elif command -v apk >/dev/null 2>&1; then
          apk add --no-cache xz >/dev/null 2>&1 || true
        fi
      fi
      if command -v xz >/dev/null 2>&1; then
        xz -dc "${TMPD}/${PKG}" | tar -xf - -C "${TMPD}"
      elif command -v unxz >/dev/null 2>&1; then
        unxz -dc "${TMPD}/${PKG}" | tar -xf - -C "${TMPD}"
      else
        tar -xJf "${TMPD}/${PKG}" -C "${TMPD}"
      fi
      ;;
    *)
      tar -xzf "${TMPD}/${PKG}" -C "${TMPD}"
      ;;
  esac
  BIN=$(find "${TMPD}" -type f -name singctl | head -n1)
  install -m 0755 "$BIN" /usr/local/bin/singctl
  rm -rf "${TMPD}"
else
  singctl update self >/dev/null 2>&1 || true
fi
mkdir -p /etc/singctl
printf '%s' '{{.CfgB64}}' | base64 -d > /etc/singctl/singctl.yaml
chmod 600 /etc/singctl/singctl.yaml
{{.InstallEnvPrefix}}singctl sr install >/dev/null 2>&1
MASTER_IP=$(printf '%s' "${SSH_CLIENT:-}" | awk '{print $1}')
if command -v nft >/dev/null 2>&1; then
  if [ -n "$MASTER_IP" ]; then
    singctl fw reconcile --persist-caller-ip --whitelist-add "$MASTER_IP" >/dev/null 2>&1 || singctl fw enable >/dev/null 2>&1 || true
  else
    singctl fw enable >/dev/null 2>&1 || true
  fi
fi
if command -v systemctl >/dev/null 2>&1; then
  for _i in $(seq 1 30); do
    if systemctl is-active --quiet caddy && systemctl is-active --quiet sing-box; then
      break
    fi
    if systemctl is-active --quiet caddy && ! systemctl is-active --quiet sing-box; then
      if find /var/lib/caddy/.local/share/caddy/certificates -name "*.crt" 2>/dev/null | grep -q .; then
        systemctl restart sing-box >/dev/null 2>&1 || true
      fi
    fi
    sleep 2
  done
  if ! systemctl is-active --quiet caddy; then
    echo "Caddy gateway failed to start after install" >&2
    exit 1
  fi
fi
