📡 QS-TLS Stage102 — 量子安全トランスポート（フォルダ同期対応）
(QKD × X25519 × SPHINCS+ × AES-256-GCM × ディレクトリ同期)

本リポジトリは QS-TLS（Quantum-Secure TLS Prototype） の
Stage102（フォルダ同期対応版） の実装です。

Stage102 では、量子安全な通信路（QS-TLS）に以下の機能を追加しました：

✔ ディレクトリ全体の暗号化同期（フォルダ単位）
✔ SHA-256 によるファイル整合性検証
✔ 途中再開（同一ファイルはスキップ）機能
✔ QKD鍵 + X25519 のハイブリッド鍵交換
✔ SPHINCS+ による PQ サーバー認証
✔ TLS風レコード層（HANDSHAKE / APP_DATA / FILE_META / FILE_CHUNK / DIR_MANIFEST / KEY_UPDATE）

量子コンピュータ時代を見据えた ポスト量子暗号 + QKD を組み合わせた安全通信プロトコルの試作品 です。

1. 概要

QS-TLS（Quantum-Secure TLS Prototype）は、
量子時代における安全通信を実現する目的で設計された 独自の TLS 風プロトコル です。

Stage101 では「暗号化ファイル送信（単一ファイル）」を実現しましたが、
Stage102 ではこれを大きく拡張し、

フォルダ丸ごとの安全同期（Directory Sync）機能

を追加しました。

2. 特徴（Stage102）
🔐 ハイブリッド鍵交換（QKD + X25519）

QKD で生成された最終鍵 final_key.bin

TLS1.3 で使われる X25519 ECDH

HKDF により QKD鍵と ECDH共有秘密を結合 → AES-256 鍵導出

🛡 Post-Quantum サーバー認証

SPHINCS+（pyspx）による PQ（耐量子）署名

クライアント側で署名検証 → 改ざん・なりすまし防止

📦 TLS風 Record Layer（自作）

独自のレコード形式を実装：

HANDSHAKE

APPLICATION_DATA

FILE_META

FILE_CHUNK

DIR_MANIFEST

KEY_UPDATE

ALERT

TLS の構造を参考にした type + length + payload 方式。

📁 ディレクトリ同期（Stage102 新機能）

manifest_utils.py を用いて：

指定ディレクトリを再帰的に走査

rel_path, size, sha256 を含む マニフェスト を生成

サーバーはマニフェストを受信し、フォルダ構造を事前に把握

同じパスのファイルが存在し、SHA-256 が一致すれば転送をスキップ

→ rsync のような 効率的・安全な同期 を量子安全通信の上で実現。

🔄 Resume-Safe（途中再開）

中断後に再同期しても、同一ファイルは送られない

ハッシュ一致で「スキップ」処理

🔒 AES-256-GCM によるデータ暗号化

すべてのデータ（テキスト・ファイル・フォルダ）が暗号化され通信

3. アーキテクチャ
Client ──QS-TLS──▶ Server
        │
        ├─ DIR_MANIFEST（暗号化JSON）
        ├─ FILE_META（ファイル情報）
        └─ FILE_CHUNK（AES-GCM暗号化データ）


サーバーは受信後：

ディレクトリ構造を再現

SHA-256 で整合性検証

完全なファイルを server_sync_root/ に保存

4. Stage101 からの進化点
段階	内容
Stage101	暗号化単一ファイル送信（AES-GCM + QS-TLS）
Stage102	暗号化フォルダ同期（マニフェスト・ハッシュ検証・再開対応）

Stage101 が「安全なファイル送信」だったのに対し、
Stage102 は プロトコルとして一段上の“安全なフォルダ同期システム” になっています。

5. フォルダ構成
stage102/
 ├── qs_tls_server.py         # サーバー（フォルダ同期対応）
 ├── qs_tls_client.py         # クライアント（/syncdir）
 ├── qs_tls_common.py         # レコード層・暗号処理
 ├── manifest_utils.py        # マニフェスト生成（Stage102）
 ├── crypto_utils.py          # AES-GCM / HKDF / X25519 / QKD
 ├── pq_sign.py               # SPHINCS+署名/検証
 ├── final_key.bin            # QKD最終鍵
 └── server_sync_root/        # 同期されたファイル保存先

6. 実行方法
サーバー起動
python3 qs_tls_server.py

クライアント起動
python3 qs_tls_client.py


クライアントで入力できるコマンド：

コマンド	説明
/sendfile	単一ファイルを暗号化して送信
/syncdir	フォルダ丸ごと暗号化同期
/keyupdate	アプリケーション鍵を更新（KeyUpdate）
/quit	セッション終了
7. セキュリティ特性

量子耐性：QKD + X25519 + SPHINCS+

機密性：AES-256-GCM

整合性：SHA-256 ファイル検証

改ざん防止：PQ署名検証

前方秘匿性：HKDF による鍵導出

再送負荷軽減：スキップ処理により重複送信を避ける

8. 必要なライブラリ
Python 3.10+
cryptography
pyspx   # SPHINCS+ PQ署名

9. 著者

鈴木基弘（Motohiro Suzuki）

10. ライセンス

MIT License