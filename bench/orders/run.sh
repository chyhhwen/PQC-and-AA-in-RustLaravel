#!/usr/bin/env bash
# 量委託單簽章的成本：下單延遲、資料表大小、備份、批次驗章。只能在 Linux 執行。
#
#   TRADE_SYSTEM=/…/trade-system bash run.sh
#
# 會建立 pqc_bench_ 開頭的四個資料庫，量完刪掉；已經有同名的就停下來，不會動到別的資料庫。
# MySQL 帳號用 MYSQL_USER、MYSQL_PWD 設定，預設是沒有密碼的 root。密碼有特殊字元時另外設 DB_URL。
# 每組預設 10000 筆，要改就設 ORDERS。
set -euo pipefail
cd "$(dirname "$0")/.."

trade=$(realpath "${TRADE_SYSTEM:?要設成 trade-system 的資料夾}")
user=${MYSQL_USER:-root}
url=${DB_URL:-mysql://$user${MYSQL_PWD:+:$MYSQL_PWD}@127.0.0.1}
count=${ORDERS:-10000}
out=results/$(uname -s | tr '[:upper:]' '[:lower:]')/orders.md
names=(無簽章 ed25519 ml-dsa-65 ed25519-ml-dsa-65)
work=$(mktemp -d)
pids=()
databases=()

query() { mysql -h127.0.0.1 -u"$user" -N -e "$1"; }
stop() {
    [ ${#pids[@]} -eq 0 ] || kill "${pids[@]}" 2>/dev/null || true
    wait || true
    for database in "${databases[@]}"; do query "DROP DATABASE $database"; done
    rm -r "$work"
}
trap stop EXIT

if [ -n "$(query "SHOW DATABASES LIKE 'pqc\_bench\_%'")" ]; then
    echo "已經有 pqc_bench_ 開頭的資料庫，請先確認能不能刪" >&2
    exit 1
fi

cargo build --release
(cd "$trade" && cargo build --release)
app=$(cd "$trade" && cargo metadata --format-version 1 --no-deps | grep -o '"target_directory":"[^"]*"' | cut -d'"' -f4)/release/trade-system

# 在空的資料夾執行，才不會讀到 trade-system 的 .env
cd "$work"
export APP_ENV=production APP_DEBUG=false APP_BASE_PATH=$trade LOG_LEVEL=error BCRYPT_ROUNDS=4
export APP_KEY=base64:$(openssl rand -base64 32)
export DB_CONNECTION=mysql SESSION_DRIVER=database CACHE_STORE=database QUEUE_CONNECTION=database
export FUGLE_API_KEY= MASSIVE_API_KEY= TRUSTED_PROXIES=
servers=()
for i in "${!names[@]}"; do
    database=pqc_bench_$i port=$((8140 + i))
    query "CREATE DATABASE $database"
    databases+=("$database")
    export DATABASE_URL=$url/$database SERVER_PORT=$port APP_URL=http://127.0.0.1:$port ORDER_SIGNING_KEY=
    if [ "$i" -gt 0 ]; then
        ORDER_SIGNING_KEY=$("$app" orders:signing-key "${names[$i]}" 2>/dev/null | cut -d= -f2-)
        "$app" orders:public-key "$work/$i.key" 2>/dev/null
    fi
    "$app" migrate --force >/dev/null 2>&1
    query "INSERT INTO $database.stocks (code, name, kind, market, created_at, updated_at)
           VALUES ('2330', '台積電', 'common', 'tw', NOW(), NOW())"
    "$app" > "$work/$i.log" 2>&1 &
    pids+=($!)
    for _ in $(seq 50); do
        (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break
        sleep 0.2
    done
    servers+=("${names[$i]}=$port")
done
cd - >/dev/null

mkdir -p "$(dirname "$out")"
bench=$(cargo metadata --format-version 1 --no-deps | grep -o '"target_directory":"[^"]*"' | cut -d'"' -f4)/release
"$bench/orders" "$out" "$count" "${servers[@]}"
kill "${pids[@]}"
wait || true
pids=()

milliseconds() { local start; start=$(date +%s%N); "$@"; echo $((($(date +%s%N) - start) / 1000000)); }
dump() { mysqldump -h127.0.0.1 -u"$user" --single-transaction --no-tablespaces "$1" orders order_signatures > "$2"; }
median() { sort -n | sed -n 2p; }
{
    printf '\n## 儲存與驗章（每組 %s 筆委託）\n\n' "$count"
    echo '資料表大小是 InnoDB 的資料加索引，備份只含 orders 與 order_signatures。備份與驗章的時間是三次的中位數。'
    printf '\n| 簽章 | orders | order_signatures | 其中索引 | 備份 | 備份時間 | 批次驗章 |\n|---|--:|--:|--:|--:|--:|--:|\n'
} >> "$out"
for i in "${!names[@]}"; do
    database=pqc_bench_$i
    query "ANALYZE TABLE $database.orders, $database.order_signatures" >/dev/null
    size() {
        query "SET SESSION information_schema_stats_expiry = 0;
               SELECT CONCAT(ROUND(($1) / 1048576, 2), ' MB') FROM information_schema.tables
               WHERE table_schema = '$database' AND table_name = '$2'"
    }
    time=$(for _ in 1 2 3; do milliseconds dump "$database" "$work/dump.sql"; done | median)
    audit=—
    if [ "$i" -gt 0 ]; then
        (cd "$work" && DATABASE_URL=$url/$database "$app" orders:export "$work/export.txt" 2>/dev/null)
        audit=$(for _ in 1 2 3; do
            "$bench/audit" "$work/$i.key" "$work/export.txt" --allow "${names[$i]}" | grep -oE '[0-9]+ 毫秒'
        done | median)
    fi
    printf '| %s | %s | %s | %s | %s MB | %s 毫秒 | %s |\n' "${names[$i]}" \
        "$(size 'data_length + index_length' orders)" "$(size 'data_length + index_length' order_signatures)" \
        "$(size index_length order_signatures)" \
        "$(awk "BEGIN { printf \"%.2f\", $(stat -c %s "$work/dump.sql") / 1048576 }")" "$time" "$audit" >> "$out"
done
cat "$out"
