#!/usr/bin/env bash
# 在本機架兩個 nginx，只差 OpenSSL 版本，量切換前後的 TLS 握手。只能在 Linux 執行。
#
#   OPENSSL30=/…/lib OPENSSL35=/…/lib bash run-local.sh
#
# 兩個變數是放 libssl.so.3 的資料夾，沒設就用系統的 OpenSSL。版本不對會直接停下來。
# nginx 固定在核心 0、客戶端固定在核心 2，要換就設 SERVER_CPU、CLIENT_CPU。
set -euo pipefail
cd "$(dirname "$0")"

work=$(mktemp -d)
stop() {
    for dir in "$work"/nginx*; do
        [ -f "$dir/nginx.pid" ] && kill "$(cat "$dir/nginx.pid")"
    done
    rm -r "$work"
}
trap stop EXIT

# 自簽 CA 與伺服器憑證，只給這次量測用
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj "/CN=pqc-bench CA" -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj "/CN=localhost" -keyout "$work/server.key" -out "$work/server.csr" 2>/dev/null
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" -days 2 \
    -extfile <(echo "subjectAltName=DNS:localhost") -out "$work/server.pem" 2>/dev/null
chmod 755 "$work"

# start 版本 埠 函式庫資料夾
start() {
    local dir="$work/nginx$1" libs="${3:+$3:}${LD_LIBRARY_PATH:-}" running
    # nginx 執行時的 OpenSSL 和編譯時不同，-V 才會另外印 running with
    running=$(LD_LIBRARY_PATH="$libs" nginx -V 2>&1 | grep -oE '(built|running) with OpenSSL [0-9.]+' | tail -1)
    case "$running" in
        *"OpenSSL $1."*) echo "埠 $2：nginx $running" >&2 ;;
        *) echo "需要 OpenSSL $1，實際是：$running" >&2; exit 1 ;;
    esac
    mkdir "$dir"
    sed "s/@PORT@/$2/" nginx.conf > "$dir/nginx.conf"
    LD_LIBRARY_PATH="$libs" taskset -c "${SERVER_CPU:-0}" nginx -p "$dir" -c nginx.conf -e error.log
}
start 3.0 8430 "${OPENSSL30:-}"
start 3.5 8435 "${OPENSSL35:-}"

cd ..
cargo build --release --bin tls
taskset -c "${CLIENT_CPU:-2}" cargo run --release --bin tls -- \
    local "$work/ca.pem" results/linux/tls.md "OpenSSL 3.0=8430" "OpenSSL 3.5=8435"
