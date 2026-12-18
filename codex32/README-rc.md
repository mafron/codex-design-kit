# Codex Design Kit v3.2 RC

**同じ過去に戻した証拠と照合基準を、別の台帳で検出するためのローカル実験です。** 実行 A、B はいずれも配送先変更サンプルの70件に成功します。最新の B を過去の A に差し替え、どこに新しい記録が残れば差し替えに気付けるかを比較します。

[10条件の図と実測結果](example-rc/review.html) ・ [結果 JSON](example-rc/results.json) ・ [全テストログ](tests-rc.log) ・ [Preview](README-preview.md) ・ [v3.1](README-v31.md)

## まず試す

同梱の codex32 ディレクトリに移動してください。Python 3.12.16、cryptography 50.0.0 で実測しました。試験とデモはローカル HTTP と SQLite を使用します。パッケージ導入後の外部通信は不要です。

```sh
python3 -m pip install -r requirements.txt
python3 -B test_rc.py
python3 -B rc32.py demo ../rc-demo
```

demo は存在しない出力先を指定します。2回の成功、設定不正による保留、失効、巻き戻しなどを一時環境で再試験し、公開用のデータだけを残します。出力先の review.html を開いてください。DEMO_COMPLETED は既知の限界を含む10条件で予想した判定と一致したことを示します。

| テスト | 今回の結果 |
|---|---:|
| v3.1 の回帰試験 | 91/91 |
| v3.2 Preview の回帰試験 | 30/30 |
| RC の試験 | 26/26 |
| 合計 | 147/147 |

v3.0 原版は未同梱で、原版112件は未実行です。原版がある場合は `python3 -B test_rc.py --v3-root ../codex-design` で旧スイートに渡せます。署名付きの検証は同梱の engine31.graph 限定です。

## オフラインで配布サンプルを監査

```sh
python3 -B rc32.py inspect example-rc
```

このコマンドの期待終了コードは **2** です。archive_signature=VALID、snapshot_status=PASS、cases=70、replay=MATCH であれば、配布時点の署名と判定を再確認できました。現在の失効や後続実行を照会できないため freshness=UNKNOWN、status=BLOCKED、code=LIVE_WITNESS_REQUIRED を返します。モデル探索の再実行は行いません。サンプルは実行 B の時点です。失効の実験はその後、一時コピー上で行われます。

## 稼働中の照合先を使う

以下は同じ codex32 ディレクトリから操作します。端末1で新規の作業場所を初期化し、1回実行してから照合用プロセスを起動します。

```sh
python3 -B rc32.py init ../rc-local
python3 -B rc32.py run ../rc-local
python3 -B rc32.py serve ../rc-local/witness
```

画面に表示されたポート番号を端末2で PORT に設定します。下の 12345 を実際の番号に置き換えてください。HTTP の照会先は 127.0.0.1 に限定しています。照会に鍵ファイルは不要です。

```sh
PORT=12345
python3 -B rc32.py audit ../rc-local/public --trust ../rc-local/trust.json --port "$PORT" --save ../receipt-A.json
python3 -B rc32.py run ../rc-local
python3 -B rc32.py audit ../rc-local/public --trust ../rc-local/trust.json --port "$PORT" --floor ../receipt-A.json --save ../receipt-B.json
```

--save は新しいファイルだけを作ります。--floor は監査側に保管した署名付きの控えを渡します。控えの連番を下限にし、対応する台帳項目のダイジェストも照合します。控えを指定しない場合は稼働中の照合先を信頼します。控え A が守れるのは A までです。B 以降の巻き戻しを検出するには新しい控えを保護してください。

設定不正の実行を追加し、過去の成功を調査できます。1行目は意図して終了コード2を返します。

```sh
python3 -B rc32.py run ../rc-local --probe-blocked
python3 -B rc32.py audit ../rc-local/public --trust ../rc-local/trust.json --port "$PORT" --floor ../receipt-B.json --last-success
```

historical=true と latest_status=BLOCKED が返ります。失効を試す場合、次の RUN-… を照会で得た成功実行の run_id に置き換えます。理由は台帳で公開されます。失効の取り消し機能はありません。

```sh
python3 -B rc32.py revoke ../rc-local --id RUN-… --reason demo
python3 -B rc32.py audit ../rc-local/public --trust ../rc-local/trust.json --port "$PORT" --last-success
```

RUN_REVOKED で保留されます。さらに古い成功への振替はありません。端末1のプロセスは Ctrl+C で終了できます。監査の終了コードは PASS が 0、FAIL が 1、BLOCKED が 2 です。統合承認は常に BLOCKED です。

## 判定の読み方

| 条件 | RC の結果 |
|---|---|
| 成功参照だけ A に差し替え | STALE_SUCCESS_POINTER |
| 公開資料と head.json を A に復元、照合先は B | ANCHOR_ROLLBACK |
| 同じ連番で末尾が異なる | WITNESS_HEAD_MISMATCH |
| 照合先まで A に復元、控え B あり | WITNESS_ROLLBACK |
| 照合先まで A に復元、より新しい控えなし | **PASS が返る。検出不能** |
| 保存済みの古い署名付き照会応答を再送 | REPLAYED_WITNESS_RESPONSE |
| 照合先停止・処理中・監査中の追記 | WITNESS_UNAVAILABLE / WITNESS_PENDING / WITNESS_CHANGED |

## 権限とデータの流れ

| 役割 | プロセスが扱うもの | 検証条件 |
|---|---|---|
| サンプル実行・再評価 | rc/worker.py、アプリ、仕様、観測データ | 鍵・照合先のパスは引数に含めない |
| 検証結果の発行依頼 | verifier 専用鍵 | 予約済みの RUN と同梱検証器の結果 |
| 失効依頼 | revoker 専用鍵 | 登録済みで未失効の実行IDと理由 |
| 台帳項目への署名 | issuer 専用鍵 | 予約票の署名、役割、対象、前の末尾、連番 |
| 最新状態の保持と照会 | witness 専用鍵、別の SQLite | 予約の排他、2つの署名、連番と履歴、監査ごとの乱数 |
| 読み取り監査 | 公開資料、別途信頼した trust.json、必要に応じて控え | 再評価の前後に新しい乱数で照会し同じ末尾を確認 |

rc/authority.py は役割ごとに別プロセスとして動きます。照合先の SQLite は公開資料と分離しています。更新はローカルの管理プロセスが行い、HTTP は読み取り専用です。署名対象には台帳ID、鍵ID、役割別の承認署名、直前のレコードのハッシュ、予約票のハッシュを含めます。rc/core.py が署名検証、rc/client.py が公開処理と監査、rc/demo.py が比較実験を担当します。照合先の各応答はその時点の台帳全体を検査します。大規模運用向けの性能評価は行っていません。

予約から確定までの中断は保留として残ります。公開側だけをもとに照合先を再構築しません。障害復旧は未実装です。テストをやり直す場合は別の新しい作業場所を使ってください。旧 audit.py と audit32.py は旧版比較用です。RC の最新性の判断には rc32.py audit を使います。

## 信頼の前提

- この配布物では同一ユーザーで鍵とプロセスを分けています。OS のユーザー分離、秘密鍵管理サービス、独立ホストへの配備、管理者の本人確認は行っていません。ローカルの管理者はすべての役割を起動でき、同じ権限のコードが鍵を読める可能性があります。未知の実装を実行する用途には使わないでください。
- trust.json は事前に正しいものを受け取る前提です。配布した公開鍵だけでは配布者の身元は証明できません。実運用ではコード、照合先、控えを変更候補から独立した権限で保護してください。公開資料、照合先、監査側の控えを一緒に戻せる場合は古い成功を検出できません。
- fingerprint はキットの指定ファイルを初期化時と照合します。ローカルで動作中の監査コード自身、OS、依存ライブラリを外部から証明する仕組みはありません。監査結果は照会時点の台帳に対するものです。失効処理の対象は実行IDです。鍵ローテーションや人間の承認の有効期限は扱いません。
