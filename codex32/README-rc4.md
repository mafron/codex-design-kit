# Codex Design Kit v3.2 RC4 ｜ 技術検証版

**リリース保留**　RC3の独立検証報告に基づく別ビルドです。この環境に残っていた v3.2 RC のコードと署名済み公開例を使い、履歴監査と管理主体の分離を追加しました。RC3原版の完全な後継配布物ではありません。元の RC2・RC3 ZIP、利用者のパッチ・試験原本、v3.0 原版は今回未入手です。旧版の 321 件と本キットの試験数を合算しないでください。

[図と検証結果](review-rc4.html) ・ [4条件の全出力](results/reproduction.json) ・ [未署名の実装検証](results/layout.json) ・ [実機試験の停止理由](results/trial.json)

## 1　再現する

新規に展開した codex32 で Python 3.12 と依存パッケージを使います。通常試験はローカルソケットと一時ディレクトリが必要です。試験は一時鍵を生成し、終了後に破棄します。

```sh
sha256sum --quiet -c SHA256SUMS
python3 -m pip install -r requirements.txt
python3 -I -B tools/check_all.py
python3 -I -B tools/reproduce.py
python3 -I -B rc2/rc32.py audit-history example-rc --scope all --verify-files --replay
```

最後のコマンドはオフラインです。復元結果が MATCH でも現時点の失効状態が不明なため終了コード 2、LIVE_WITNESS_REQUIRED が正常です。公開例に同梱した鍵だけを使う場合、配布元の本人性は確認できません。

| 今回の試験 | 件数 | 実行範囲 |
|---|---:|---|
| [旧RC](results/old-tests.log) | 147 | 91＋30＋26。既存CLIは旧方式の再現専用 |
| [履歴互換](results/compat.log) | 27 | 記述から作成した独自の回帰試験。ローカルの旧RC Witness も使用 |
| [権限条件・署名手順](results/roles.log) | 26 | 権限判定と Worker をテスト用に置換した手順試験を含む。署名、再評価、SQLite台帳、照会と失効は実処理 |
| [移行](results/migration.log) | 6 | 合成した最小の旧版アーカイブを使用 |

合計206件。実機の権限分離は別の合格条件です。tools/layout.py は Worker 用の配布ファイルだけを複製し、旧 run.py を未署名で実行して HTTP・SQLite の70件とモデル22パターンを外側で照合します。署名経路から呼び出す代替手段はありません。旧コードは [RCの説明](README-rc.md) を参照してください。

## 2　監査結果の読み方

| 入力 | 署名時 | 最新再評価 | 履歴 | 一致した実行 | 主な診断 |
|---|---|---|---|---|---|
| 正常な公開例 | PASS | PASS | COMPLETE | 2/2 | LIVE_WITNESS_REQUIRED |
| 最新の correct.json 欠落 | PASS | BLOCKED | INCOMPLETE | 1/2 | FILE_HASH_MISMATCH |
| 未登録の unknown 追加 | PASS | PASS | CORRUPT | 2/2 | UNREGISTERED_RUN |
| 両方 | PASS | BLOCKED | CORRUPT | 1/2 | UNREGISTERED_RUN ＋ runs 内の欠落詳細 |

latest_signed_status は検証済み署名が伝える当時の判断、latest_run は保存データを使った再検査の判断です。replay_eligible は署名時 PASS の件数、matched_runs はその中で再評価が MATCH の件数です。未登録物は unexpected_runs に記録し、再評価の母数に加えません。登録済みの一致と台帳外データの混入を同時に表現できます。履歴走査は監査中の変化を再検査しますが、ストレージの原子的なスナップショット取得は別途必要です。

## 3　RC3の保存と移行候補

旧版の信頼基準が有効なまま、原本と変更候補を別の場所に作ります。RC3配布時に独立して保管したZIPのSHA-256を RC3_ZIP_SHA256 として渡します。取得したファイル自身だけから信頼する値を決めないでください。

```sh
python3 -I -B tools/preserve_rc3.py --zip ../rc3.zip --sha256 "$RC3_ZIP_SHA256" --dest ../review-rc3
```

- ZIPの固定値、全ファイルの SHA256SUMS、対象APIを確認してから新規出力します。標準の codex32/ 配下を想定します。入力のPythonは実行しません。
- frozen/codex32 は元の内容を維持した読み取り専用ファイルのコピーです。管理者による再変更の防止は外部保存先で行います。旧署名証拠は当時の監査器・承認済みポリシー・公開鍵・控え・依存環境と一緒に保管してください。
- compat/codex32 は rc2/history.py に出力互換用の処理を追加し SHA256SUMS を更新した候補です。history.patch と versions.json を出力します。元の署名・再評価関数を保持します。実際のRC3への適用は未実測です。新しい基準の審査が必要です。既存証拠の AUDITOR_CHANGED を無効にする処理はありません。
- 原版を使う追加試験は信頼できるソースだけを指定します。次のコマンドは RC2 の Retention・Live のテストを読み込み、このキットの rc2/history.py に対して実行します。旧隔離実装専用の2件を除いて27件を要求します。元のクラス構成が異なる場合は停止します。RC3候補の統合試験は別途そのコピーで実施してください。

```sh
python3 -I -B tools/compat.py --rc2-root ../rc2-original/codex32
python3 -I -B tools/check_all.py --v3-root ../codex-design --rc2-root ../rc2-original/codex32
```

## 4　管理主体の隔離試験

使い捨てLinuxコンテナ専用です。新規展開直後のディレクトリでイメージを作ってください。コンテナ内の管理プロセスが未使用の数値 UID/GID 48101〜48106 に子を切り替え、一時ディレクトリごとに所有権を分離します。既存のホストアカウントの変更はありません。管理プロセスとコンテナ基盤は信頼対象です。コンテナの外から秘密鍵やサービスを渡さないでください。

```sh
docker build -f Containerfile -t cdk32-rc4 .
mkdir -p ../rc4-public
docker run --rm --network none --read-only --tmpfs /tmp:rw,nosuid,nodev,mode=1777 --security-opt no-new-privileges --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID --cap-add DAC_OVERRIDE --mount "type=bind,src=$(cd ../rc4-public && pwd),dst=/export" cdk32-rc4 probe --out /export/probe
docker run --rm --network none --read-only --tmpfs /tmp:rw,nosuid,nodev,mode=1777 --security-opt no-new-privileges --cap-drop ALL --cap-add CHOWN --cap-add SETUID --cap-add SETGID --cap-add DAC_OVERRIDE --mount "type=bind,src=$(cd ../rc4-public && pwd),dst=/export" cdk32-rc4 trial --out /export/trial
```

出力には空の専用ディレクトリを割り当てます。probe と trial は異なる一時サイトを作ります。再実行は新しい出力先にします。コンテナとBubblewrapの組合せはこの作業環境では未検証です。名前空間の作成、プロセスの情報取得、権限切替などが禁止された環境では停止が正しい挙動です。保護を無効にする手順は用意していません。

- probe は各役割について実UID・実効UID・保存UID、GID、補助グループ、能力、所有者とモードを検査します。Approver、Verifier、Issuer、Revoker、Witness、Auditor の6者が各6鍵、台帳、控えに対して読み書き用の open を試みます。内容は変更しません。96操作のうち所有者16許可、他者80拒否が基準です。不在を管理主体の拒否成功に数えません。結果は PROBES_ONLY です。
- trial は発行ごとに署名付きの予約票を保存し、同じnonceで6者が検査結果に署名します。Workerの18操作は独立に確認し、見えないパスも拒否として扱います。ホスト側で名前空間6種と読み取り専用マウントを確認します。Verifierが隔離外で出力の再評価を行い、Issuerが署名、Witnessが登録、Auditorが控えを更新します。発行2回、再照会、最新実行の失効まで期待どおりなら試験は PASS です。最後の監査は RUN_REVOKED です。release と integration は常に BLOCKED です。
- 同一のコンテナ管理者が全体を制御し、実験用の承認鍵と基準も初期化します。本番の承認者本人確認、独立した信頼基準の配布、外部ストアの保護、鍵更新、発行中断後の復旧は範囲外です。署名付きの検査結果は管理プロセスと検査プログラムの信頼を仮定します。任意の候補コードをこの実験環境に取り込まないでください。
- 稼働終了時に鍵と台帳は破棄し、公開コピーだけを残します。署名・ハッシュを照合するには、外部で保管した承認公開鍵と正規化ポリシーのダイジェストの両方を指定してください。実験時の標準出力に approver と pin が表示されます。公開コピーに添付された値だけを使うと独立性は成立しません。

```sh
python3 -I -B rc4/offline.py ../rc4-public/trial/public-copy --root-key "$APPROVER_PUBLIC" --pin "$POLICY_SHA256" --probes ../rc4-public/trial/result.json
```

オフライン判定は常に BLOCKED です。署名された予約票は各イベントの payload.permit に含まれます。公開済みの過去の実行と結合できます。失効済みでも保存時点の署名と履歴は維持されます。観測とWorker内の報告生成は同じ領域です。外部再評価は観測値の独立採取を保証しません。
