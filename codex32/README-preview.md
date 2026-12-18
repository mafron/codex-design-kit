# Codex Design Kit v3.2 Preview

**署名された過去の成功を、直近の成功と取り違えないための実験です。** 配送先変更の v3.1 正式版に、署名付きの台帳、失効記録、公開鍵だけを使う監査を追加しました。回帰試験の PASS には、意図して入れた不具合を期待どおり検出できたことが含まれます。すべての経路で統合承認は BLOCKED です。

[実験レポート](example32/review.html) ・ [機械可読な実測値](example32/results.json) ・ [テストログ](tests.log) ・ [v3.1 の手順](README-v31.md)

## 最初の確認

Python 3.12.16、cryptography 50.0.0 で確認しました。展開した codex32 ディレクトリから実行します。HTTP 試験にはループバックへの接続許可と一時ファイルを作れる環境が必要です。依存パッケージの導入後、監査だけなら HTTP サーバーも外部ネットワークも不要です。

```sh
python3 -m pip install -r requirements.txt
python3 -B audit32.py --out example32/reports --anchor example32/anchor --last-success
python3 -B test32.py
python3 -B demo32.py --out ../fresh-demo
```

- 監査は正常な実行 B を検査します。出力の signature が VALID、freshness が FRESH、validity が NOT_REVOKED、replay が MATCH、cases が 70 になることを確認してください。
- test32.py は v3.1 の91件と新規30件を実行します。v3.0 原版がある場合は `python3 -B test32.py --v3-root ../codex-design` で旧テストも呼び出せます。新規30件と署名対象は常に同梱の engine31.graph を使用します。今回の配布確認で原版112件は未実行です。
- demo32.py には存在しない出力先を指定します。隔離した一時ディレクトリに試験用の鍵を作り、同じ70件を2回実行します。公開検証用に通常状態のコピーと比較結果を残し、秘密鍵は一時ディレクトリとともに破棄します。例の署名やIDは再実行ごとに変わります。
- v3.1 の run.py と audit.py は元の動作のままです。reports は旧版用です。署名付きの出力に直接 run.py を実行すると未登録の実行として検出されます。

## 再現した事象と判定

A、B の順に成功し、検証内容の SHA-256 が一致することを確認しました。複数の条件を比較するため、各操作は一時コピーで行います。保存したサンプルは B の成功時点です。

| 操作 | 結果 | 解釈 |
|---|---|---|
| B の成功参照だけ A に戻し、旧 audit.py を両参照で実行 | 両方 PASS | 各実行は70件とも再評価に成功 |
| 同じ差し替えを audit32.py で検査 | BLOCKED / STALE_SUCCESS_POINTER | 台帳の署名は有効。直近の成功IDと不一致 |
| 証拠側の台帳とファイルだけを A に戻す | BLOCKED / LOG_LENGTH_MISMATCH | 独立した末尾の連番と不一致 |
| B の後に履歴設定不正で保留 | 最新は BLOCKED、過去の成功は PASS | 過去の照会には historical=true、latest_status=BLOCKED を付与 |
| B の失効記録を追記 | BLOCKED / RUN_REVOKED | 成功参照を A に繰り上げない |
| 証拠と照合基準を丸ごと A に戻す | **PASS、検出不能** | 外部の最新状態が失われると、同じ時点の整合したコピーを区別できない |

## 自分の台帳で試す

最初に専用の新しい3ディレクトリを用意します。init が作成するため事前に作成しないでください。作業場所は同一端末でもディレクトリ同士を重ねないでください。鍵は成果物やソース管理に含めないでください。

```sh
python3 -B issuer.py init --out ../trial-reports --anchor ../trial-anchor --private ../trial-secret
python3 -B issuer.py run --out ../trial-reports --anchor ../trial-anchor --private ../trial-secret
python3 -B audit32.py --out ../trial-reports --anchor ../trial-anchor
python3 -B issuer.py run --out ../trial-reports --anchor ../trial-anchor --private ../trial-secret --probe-blocked
python3 -B audit32.py --out ../trial-reports --anchor ../trial-anchor --last-success
```

4行目は不正な履歴設定を使う試験です。意図して終了コード2を返します。5行目は直前の成功を照会します。次のコマンドの RUN-… を5行目の run_id に置き換えると、試験用の失効記録が追加されます。理由は公開記録に入るため機密情報は書かないでください。

```sh
python3 -B issuer.py revoke --out ../trial-reports --anchor ../trial-anchor --private ../trial-secret --run-id RUN-… --reason test
python3 -B audit32.py --out ../trial-reports --anchor ../trial-anchor --last-success
```

終了コードは監査成功が 0、検証結果 FAIL が 1、保留が 2 です。失効記録の追記成功は 0 です。失効は取り消せません。必要なら新しい検証を実行してください。

## 署名と監査の範囲

1. issuer.py の init で Ed25519 鍵を生成し、独立して管理する前提の head.json に公開鍵、台帳ID、連番、末尾のダイジェスト、サンプル・ポリシー・検証コードのファイル集合のハッシュを登録します。集計対象は trust32/protocol.py の artifacts で定義します。OS、依存パッケージ、Python 処理系、Git の出所は証明しません。
2. issuer.py は新規の実行だけを受け付けます。既存レポートへの署名機能はありません。台帳と両参照を確認し、pending=true を記録してから同梱 run.py を別プロセスで実行します。秘密鍵のパスや値は引数に渡しません。公開前後に v3.1 の監査を実施します。成功時に70件の再評価とキャンペーン集計値を確認します。FAIL、BLOCKED にも発行できますが、その際にケースの再評価は行いません。
3. attestations 配下の連番別 JSON には RUN または REVOKE を格納します。前の署名付きレコード全体の正規化 SHA-256 を previous_manifest_sha256 に入れます。署名は接頭辞と payload の SHA-256 バイナリを連結したバイト列に対するものです。JSON の正規化は UTF-8、キー昇順、空白なし、非有限数禁止の Python 実装です。署名後に最新の head.json を置換します。中断で pending が残ると監査は保留されます。自動復旧や複数マシンの合意形成には対応しません。テストをやり直す場合は証拠を残して別の新規ディレクトリを使います。
4. audit32.py は全レコードの署名と順序、鎖、外部の末尾、両参照を検査します。どちらかの参照が古ければ両方の照会を止めます。失効は照会対象について判定します。ファイルと観測データの詳細な再検証は選んだ実行だけが対象です。過去の全ファイルの再評価、モデル探索、HTTP の再実行は行いません。
5. signature は台帳の署名、freshness は指定した基準上の順序、validity は照会対象の失効状態を表します。FRESH は実時間での有効期限や最新コミットとの一致を表しません。--last-success は過去の調査用です。統合可否には使用できません。

## 信頼の前提と次の作業

この Preview では同一ユーザーで役割を模擬しています。通常のファイルの書き込み権限、ローカルロック、個々のファイルの置換を利用します。配布例は公開鍵と照合基準も同梱しているため、誰が配布したかを第三者に証明するものではありません。署名は指定の公開鍵との対応を検査します。業務上の承認者の本人確認は行いません。

同じアカウントで動くコードは鍵や照合基準にアクセスし得ます。発行側でも同梱アプリケーションのモジュールを読み込みます。未知の候補コードを実行する用途には使わないでください。実運用には別の権限での検証、鍵サービスと署名依頼の認証、保護された単調な連番の取得、失効権限と承認権限の分離、鍵更新、障害復旧が必要です。実行結果の失効と、鍵の失効・人間の承認撤回は別の操作です。この試作は最初の操作だけを扱います。
