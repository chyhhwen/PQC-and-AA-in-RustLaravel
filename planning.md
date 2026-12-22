# 在 Laravel Rust 中導入後量子密碼與演算法敏捷性：以模擬交易系統為例

> 狀態：大綱（草稿）
> 實驗對象：[trade-system](https://github.com/chyhhwen/trade-system)
> （Laravel Rust 0.1 + React + MySQL 的台股模擬交易系統）

---

## 1. 研究動機

- NIST 已於 2024 年發布後量子標準：FIPS 203（ML-KEM）、FIPS 204（ML-DSA）、
  FIPS 205（SLH-DSA）。
- 「先收集、後解密」（Harvest Now, Decrypt Later）：現在被截收的流量，
  未來可能被量子電腦解開。這是**機密性**風險，對應 TLS 金鑰交換。
- 簽章的風險不同：足夠強的量子電腦能從公鑰推出傳統簽章的私鑰，進而**偽造**簽章。
  需要長期保存、日後仍要驗證的紀錄（例如委託單稽核紀錄）會受影響。
- Laravel 於 2026-12-01 釋出 Laravel Rust 公開 beta（0.1.x）。
  框架還在早期，現在正是能影響密碼設計的時候。
- 量子電腦威脅的是**公開金鑰**密碼（TLS 金鑰交換、簽章）。
  AES-256 這類對稱加密一般認為仍然安全，因此本研究不評估 AES 的抗量子性；
  但「換了演算法，舊密文就無法解密」是敏捷性問題，仍納入 RQ4。

## 2. 現況盤點（已確認）

| 項目 | 現況 | 是否後量子 |
|---|---|---|
| `laravel::crypt`（cookie、session、`Encrypted<T>`） | 預設 AES-256-CBC 加 MAC | 不需要（對稱式） |
| 使用者連線（HTTPS） | app 只監聽 127.0.0.1，TLS 由前端反向代理處理 | 取決於代理的 OpenSSL 版本 |
| 對外 API 呼叫（TWSE、Fugle、Massive） | reqwest 0.13.5 → rustls 0.23.47 → **ring 0.17.14** | **否**，ring 不支援 X25519MLKEM768 |
| 委託單完整性 | 無簽章 | — |
| 換演算法的能力 | 文件明載：換 `APP_CIPHER` 後舊密文無法解密 | **缺口** |

> 來源：trade-system 的 `Cargo.lock`（commit `d75d621`）。
> lock 檔中 aws-lc-rs 出現 0 次，相依 ring 的只有 rustls 與 rustls-webpki。

## 3. 研究問題

- **RQ1**：為委託單稽核紀錄加上後量子簽章（ML-DSA），相較 Ed25519，
  在真實 Web 流程中多出多少延遲與儲存成本？
- **RQ2**：同一演算法的兩種 Rust 實作，aws-lc-rs（包 C 函式庫）和
  RustCrypto（純 Rust），差距有多大？
- **RQ3**：把 rustls 的後端從 ring 換成 aws-lc-rs，對外連線能不能啟用
  X25519MLKEM768？代價是什麼（編譯時間、執行檔大小、建置相依）？
- **RQ4**：怎麼讓 Laravel Rust 支援「換演算法」，同時讓舊資料能逐步遷移？

## 4. 研究方法

### 威脅模型：委託單稽核紀錄

- **目的**：讓第三方（稽核者）只憑公鑰，就能確認委託紀錄在簽章後沒有被竄改。
- **簽章者**：trade-system 伺服器。
- **驗證者**：持有公鑰的稽核者，不需要信任資料庫，也不持有任何秘密金鑰。
- **防範對象**：
  - 能改寫資料庫或備份、但拿不到簽章私鑰的人
  - 未來能用量子電腦破解傳統簽章的偽造者
- **為什麼不用 HMAC**：HMAC 也抗量子，但驗證者必須持有同一把金鑰，
  等於也能偽造紀錄，不適合交給第三方驗證。
- **金鑰管理**：私鑰不進資料庫、不進版本控制，與資料庫分開存放；
  每把金鑰有識別碼（key id），公鑰透過資料庫以外的管道交給稽核者。
- **不防範**：
  - 應用伺服器被入侵或私鑰外洩
  - 使用者否認下單（使用者沒有自己的金鑰，本設計不提供使用者端的不可否認性）
  - 整筆紀錄被刪除（逐筆簽章偵測不到；選做：定期簽署筆數與雜湊的檢查點）

### 階段一：基準量測（框架無關，RQ1、RQ2）

獨立的 Rust crate，只量演算法本身。

- 簽章：Ed25519、ML-DSA-44／65／87、Ed25519 + ML-DSA-65 混合簽章
- 金鑰交換：X25519、ML-KEM-768、X25519MLKEM768（混合）
- 實作：aws-lc-rs；RustCrypto `ml-dsa`、`ml-kem`，
  搭配 dalek 的 `ed25519-dalek`、`x25519-dalek`
- 平台：Windows 與 Linux 各量一次。aws-lc-rs 在 Windows 不使用 ML-KEM、ML-DSA、
  Curve25519 的組合語言，RQ2 的結論要以 Linux 為準
- 量測項目：
  - 產生金鑰、簽章、驗章、封裝、解封裝的延遲（中位數、p95、p99）
  - 公鑰、私鑰、簽章、KEM 密文的大小（bytes）
- 控制變因：release build、預熱、固定在同一個核心、每輪換起始順序；
  每項操作 10 輪 × 500 次，並報告輪間變異
- ML-DSA 簽章兩邊都用隨機化模式；驗章分成「含解析公鑰」與「公鑰已載入」
- 輸出：腳本直接印出 Markdown 表格，不手抄數字

### 階段二：TLS 遷移（RQ3）

把 trade-system 的 rustls 後端從 ring 切到 aws-lc-rs，分三組量測：

- **受控組（對外連線的延遲以此為準）**：在本機架設 nginx + OpenSSL 3.5，
  讓切換前後的 rustls 分別連線，量握手延遲、ClientHello 大小與封包數，
  排除外部網路與對方伺服器的影響。reqwest 拿不到協商群組，也沒辦法只量握手，
  所以直接用同版本、同設定的 rustls
- **拆開兩種成本**：切換後同時換了後端和演算法，另外量一組「aws-lc-rs，只用 X25519」
- **外部 API（只記錄協商結果）**：分別連 TWSE、Fugle、Massive，
  記錄實際協商到的金鑰交換群組，不比較延遲
- **使用者連線（反向代理）**：用同一個支援 X25519MLKEM768 的客戶端，
  分別連 nginx + OpenSSL 3.5 與 OpenSSL 3.0，記錄協商群組與握手延遲

另外比較後端切換前後的建置成本：

- 冷編譯與增量編譯的時間
- release 執行檔大小
- 建置需求（階段一在 Windows 開 `prebuilt-nasm`，只需要 C 編譯器，
  不用裝 CMake 與 NASM）

### 階段三：標記格式與委託單稽核簽章（RQ1、RQ4）

先定義格式，再實作簽章，避免事後改資料表。

1. **標記格式**：簽章與密文共用一套規則，包含格式版本、演算法識別（alg id）
   與金鑰識別（key id）
   - 標記要納入簽章或 MAC 的保護範圍，不能只附在外面
   - 驗證端用允許清單決定可接受的演算法，並檢查 alg id 與 key id 相符，
     避免降級攻擊
   - 標記是 `v1.{用途}.{alg id}.{key id}.`，接在內容前面一起簽。用途（委託單是
     `order`）避免一種用途的簽章被拿去當另一種
   - key id 是公鑰 SHA-256 的前 8 bytes，由公鑰算出來，不用另外編號
   - 混合簽章用自己的 alg id（`ed25519-ml-dsa-65`），拆開後任一半都不能單獨使用
2. **正規化序列化**：固定欄位順序與數值格式，避免驗章因格式不同而失敗。
   只簽下單當下就確定、之後不會改變的欄位；成交、取消等狀態不在簽章範圍內。
   股票用代號而不是資料庫編號，否則改 `stocks` 就能換掉委託的股票而不被發現
3. **簽章動作**：在 `src/actions/` 新增，下單時由伺服器簽章，
   與委託單在同一個 transaction 寫入
4. **資料表**：簽章存成獨立的資料表（委託單 id、alg id、key id、簽章），
   一筆委託單可以有多個簽章，供階段四加簽
5. **稽核驗證**：寫一個 console 指令匯出紀錄，再用獨立程式只憑公鑰批次驗章；
   一般查詢不驗章

- 對照組：無簽章、Ed25519、ML-DSA-65、Ed25519 + ML-DSA-65 混合
- 量測項目：
  - 下單 API 的端到端延遲
  - 每 1 萬筆委託單的資料表與索引大小
  - mysqldump 備份的大小與時間
  - 批次驗證 1 萬筆的時間
- 正確性測試：竄改委託欄位、簽章、alg id 或 key id 後，驗章都必須失敗

### 階段四：演算法遷移（RQ4）

- `laravel::crypt` 的加密器在啟動時依設定建立，框架沒有替換的入口，所以標記格式
  做在應用程式這一層；cookie、session、`Encrypted<T>` 要框架支援才能套用
- 密文的標記是 `v1.crypt.{alg id}.{key id}.`，納入 AEAD 的驗證範圍，解密依標記選擇
  演算法，新舊演算法可以並存。每種演算法用 HKDF 從 `APP_KEY` 各導出一把金鑰
- 沒有標記的舊密文，一律交給 `laravel::crypt` 依 `APP_CIPHER`
  （預設 AES-256-CBC 加 MAC）處理，所以換演算法時不改 `APP_CIPHER`
- 參考官方的 `users:reencrypt-tokens` 範例，寫一個逐批遷移的 console 指令
- 簽章遷移採**加簽**而不是覆蓋：先驗證舊簽章，再加上新演算法的簽章，
  保留原始證據
- 驗證方式：在 transaction 中執行後 rollback，或用測試資料庫，**不動正式資料**
- 驗證項目：新舊資料並存時都能解密與驗章；遷移中斷後可以接續執行

## 5. 實驗環境

| 項目 | 規格 |
|---|---|
| Rust | ≥ 1.99（Laravel Rust 的最低要求） |
| 資料庫 | MySQL 8.4 LTS |
| 反向代理 | nginx + OpenSSL 3.5（對照組：OpenSSL 3.0） |
| 硬體 | AMD Ryzen 5 5600（6 核心 12 執行緒）、32 GB 記憶體 |
| 作業系統 | Windows 11 Home（10.0.26300）；Linux（待填） |

## 6. 預期成果

1. 一份可重現的量測資料集與腳本（放在 GitHub）
2. trade-system 的後量子分支：
   - TLS 後端換成 aws-lc-rs
   - 委託單稽核紀錄加上 ML-DSA 簽章，附獨立驗證程式
   - 支援演算法標記與遷移指令
3. 專題報告：成本量測、設計取捨、給 Laravel Rust 的改進建議
4. （選做）把演算法敏捷性的問題回報給 laravel/rust-framework

## 7. 進度規劃

| 週次 | 工作 |
|---|---|
| 1–2 | 文獻閱讀、建立環境、讓 trade-system 跑起來 |
| 3–4 | 階段一：基準量測 |
| 5–6 | 階段二：TLS 遷移與量測（含反向代理） |
| 7–9 | 階段三：標記格式、委託單稽核簽章 |
| 10–11 | 階段四：演算法遷移 |
| 12–13 | 整理數據、撰寫報告 |
| 14 | 口頭報告準備 |

## 8. 風險與限制

- **Laravel Rust 仍是 0.x**：1.0 之前的版本可能有不相容的變更。
  做法：鎖定 `Cargo.lock`，報告中註明使用的版本。
- **ML-DSA API 可能變動**：aws-lc-rs 從 1.18 起已列為穩定 API，
  但 RustCrypto `ml-dsa` 還是 0.x。版本固定在 `bench/Cargo.toml`。
- **實作未經稽核**：RustCrypto `ml-kem` 的頁面明寫從未經過獨立稽核。
  本研究只做量測與設計，不主張可直接上線。
- **對方伺服器不一定支援**：TWSE 等 API 若不支援後量子群組，
  就只能記錄「客戶端已提供、伺服器未採用」。
- **稽核簽章的保護有限**：只能發現簽章後的竄改，
  伺服器被入侵、私鑰外洩或整筆刪除都不在保護範圍（見第 4 節威脅模型）。
- **資料授權**：Fugle 等資料的授權禁止轉散布，
  公開的資料集只放量測數字，不放行情資料。

## 9. 參考資料

- NIST FIPS 203／204／205
- Laravel Rust 文件：<https://laravel.com/rust/docs/0.x>
- Laravel Rust 加密文件：<https://laravel.com/rust/docs/0.x/encryption>
- rustls 預設值說明：<https://docs.rs/rustls/latest/rustls/manual/_06_defaults/>
- aws-lc-rs：<https://docs.rs/aws-lc-rs>
- RustCrypto ML-KEM：<https://docs.rs/ml-kem>
- Cloudflare PQC 支援整理：<https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/>
- Bensebaa, A. (2026). *Execution-time and microarchitectural profiling of
  RustCrypto and PQClean ML-KEM/ML-DSA implementations under Linux cgroup
  resource constraints.* IACR ePrint 2026/915.
  <https://eprint.iacr.org/2026/915>
- 1Password：Post-quantum TLS without code changes
  <https://1password.com/blog/post-quantum-tls-without-code-changes>
