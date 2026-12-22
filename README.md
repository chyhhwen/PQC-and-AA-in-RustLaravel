# 在 Laravel Rust 中導入後量子密碼與演算法敏捷性：以模擬交易系統為例

*Post-Quantum Cryptography and Algorithm Agility in Laravel Rust: A Trading System Case Study*

本專題在台股模擬交易系統 [trade-system](https://github.com/chyhhwen/trade-system)
（Laravel Rust + React + MySQL）中導入後量子密碼，量測實際成本，
並設計一套能更換演算法、又不影響舊資料的機制。

## 為什麼做這個

- **機密性**：現在被截收的 TLS 流量，未來可能被量子電腦解開
  （Harvest Now, Decrypt Later）。
- **真實性**：Ed25519 等傳統簽章未來可能被偽造，影響需要長期保存的紀錄。
- **敏捷性**：Laravel Rust 更換 `APP_CIPHER` 後，舊密文就無法解密，
  缺少逐步更換演算法的機制。

## 進度

| 階段 | 內容 | 狀態 |
|---|---|---|
| 一 | 基準量測：簽章與金鑰交換的延遲、大小 | Windows 已量測，Linux 未量 |
| 二 | TLS 遷移：對外連線與反向代理 | 程式與量測腳本完成，正式數字未量 |
| 三 | 標記格式與委託單稽核簽章 | 未開始 |
| 四 | 演算法遷移：密文重新加密、簽章加簽 | 未開始 |

研究問題、威脅模型、量測方法與限制，見 [planning.md](planning.md)。

## 執行基準量測

需要 Rust 1.99 以上和 C 編譯器：Windows 用 Visual Studio Build Tools 的 C++ 工具，Linux 用 gcc 或 clang。

```shell
cd bench
cargo test --release
cargo run --release
```

- 測試會讓 aws-lc-rs 與 RustCrypto 互相驗證，確認兩邊算的是同一個演算法。
- 量測約一分鐘，會覆寫 `bench/results/` 下該作業系統的資料夾
  （Windows 的結果：[report.md](bench/results/windows/report.md)）。
  `report.md` 是彙整表格，`latency.csv` 是每輪數據。
- 量測前先關掉吃 CPU 的程式。報告的「輪間變異」超過 10% 時，p95 和 p99 不可靠。
- 可以指定輪數、每輪樣本數和輸出資料夾：`cargo run --release -- 10 500 其他資料夾`
- Linux 會固定在啟動時的核心，要自己選就加 `taskset`：`taskset -c 4 cargo run --release`

> aws-lc-rs 在 Windows 不使用 ML-KEM、ML-DSA、Curve25519 的組合語言，只跑 C 版本。
> Windows 的結果不能用來推論 Linux 上的表現。

## 階段二：TLS

查 trade-system 用到的三個 API 協商到哪個金鑰交換群組。只做握手，不需要 API 金鑰，
Windows 和 Linux 都能跑：

```shell
cd bench
cargo run --release --bin tls -- probe
```

量本機握手只能在 Linux 跑，需要 nginx、openssl，以及 OpenSSL 3.0 和 3.5 的函式庫。
腳本會架兩個只差 OpenSSL 版本的 nginx，量切換前後的握手，結果寫到
`bench/results/linux/tls.md`：

```shell
OPENSSL30=/路徑/lib OPENSSL35=/路徑/lib bash bench/tls/run-local.sh
```

兩個變數是放 `libssl.so.3` 的資料夾，系統內建的那一版可以不設。

## 使用限制

本專題只做量測與設計，**不建議直接用於正式環境**。
部分後量子實作仍是 0.x 版，或未經獨立稽核。

## 授權

[MIT](LICENSE)
