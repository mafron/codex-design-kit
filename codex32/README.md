# Codex Design Kit v3.2 RC7　再構成版

[実行結果](review-rc7.html) ・ [復旧試験](results7/after.json) ・ [有限状態検査](results7/model.json)

**前回のRC7アーカイブとは異なる再構成版です。正式リリースと統合承認は BLOCKED です。** 
RC4配布ソースを基に、記録されたRC7の復旧処理、監査、有限モデル、試験を復元しました。旧RC7やRC6の配布原本、当時の比較パッチ、旧実測ログは含みません。既存の試験と再作成した試験を合わせて287件です。前回と件数は同じですが、試験項目の完全一致は未確認です。今回の実測記録は results7/ に保存しています。従来の資料は当時の参考情報です。

## 実行手順

Linux、Python 3.12、fork、SQLite、ローカルHTTPを使用します。新しい展開先の codex32 直下から実行してください。

```sh
sha256sum --quiet -c SHA256SUMS
python3 -m pip install -r requirements.txt
python3 -I -B tools/check_all.py
python3 -I -B tools/preconditions.py > ../after.json
python3 -I -B tools/verify_model.py > ../model.json
```

preconditions.py は check_all.py 内の9件の再実行です。verify_model.py は別集計です。コピーしたv3.0およびv3.2 RC2の原版を別途信頼できる場合、以下の外部経路があります。今回は未実行です。

```sh
python3 -I -B tools/check_all.py --v3-root ../codex-design --rc2-root ../rc2-original/codex32
python3 -I -B tools/verify_model.py --v3-root ../codex-design
```

## 試験範囲

- 旧キット由来206件、発行と再中断37件、証拠の異常・復元21件、履歴矛盾等9件、索引と処理順序13件、模擬drill 1件を実行しました。署名や復旧の障害試験はUIDとWorkerを試験用に置換しています。SQLite、Ed25519署名、ファイル保存、プロセス終了は実処理です。未署名の配置試験でHTTP・SQLiteの実装70ケースを再評価しました。
- rc4/recovery.py は復旧ロック下で、署名・登録・公開を進める前に現在の予約票、過去の取消証拠、台帳と公開データを照合します。確定済みの事実を保持し、単純な欠落は署名済み証拠から復元します。矛盾が残る場合は停止し、上書きしません。journal_preserved は復旧前後のジャーナルのバイト一致を示します。処理の確定有無が不明な場合、該当する副作用は null です。単一の正規書き込み経路を前提とし、外部の同時書き換えや停電への耐性は保証しません。
- rc4/witness.py は OPEN、CANCELLED、REGISTERED を未処理予約、署名済み取消記録、署名済み発行・失効イベントから再構成します。全件の依頼・予約票ハッシュを検査し、重複や余剰、欠落、未知の状態を拒否します。
- assurance/ は中断位置5通り、証拠状態5通り、外部修復の有無2通りの有限モデルです。公平性を仮定せず再中断は最大1回としています。矛盾が解消されない場合は処理位置とジャーナルを維持した保留を正しい終端とします。これはPython実装全体の証明ではありません。
- 署名は再構成版専用の 3.2-RC7-Rebuild ポリシーと署名ドメインを使います。旧信頼基準の自動置換はしません。旧版の署名検証には発行時点の監査器と承認基準が必要です。

## 隔離環境の実機確認用

専用Linux試験環境で使うコマンドです。この環境ではUID分離とWorker隔離の一貫実行は未実証です。隔離に失敗しても非隔離経路に切り替えません。

```sh
python3 -I -B tools/worker_check.py
docker build -f Containerfile -t cdk32-rc7 .
sh tools/container.sh probe access01
sh tools/container.sh matrix files01
sh tools/container.sh trial trial01
export RC7_VOLUME=cdk32-rc7-rebuild-drill01
docker volume create "$RC7_VOLUME"
sh tools/container.sh init setup01
```

drill は初期化直後の空の専用試験サイトでのみ実行します。試験鍵が残るボリュームは配布しないでください。初期化時の承認公開鍵とポリシーダイジェストを別途確認し、APPROVER_PUBLIC と POLICY_SHA256 に設定します。本人認証、鍵更新、外部保全は範囲外です。

```sh
sh tools/container.sh drill drill01 --root-key "$APPROVER_PUBLIC" --pin "$POLICY_SHA256"
sh tools/container.sh recover recover01 --root-key "$APPROVER_PUBLIC" --pin "$POLICY_SHA256"
sh tools/container.sh cancel-audit history01 --root-key "$APPROVER_PUBLIC" --pin "$POLICY_SHA256"
sh tools/container.sh audit audit01 --root-key "$APPROVER_PUBLIC" --pin "$POLICY_SHA256"
```
