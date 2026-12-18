# Codex Design Kit

**v3.2 受入候補 ｜ RC7で機能凍結 ｜ 正式リリースは BLOCKED**

安全性・進行性・機能的正当性をモデルで検査し、同梱のHTTP・SQLiteサンプルと証拠を照合する検証キット。対象は管理下の単一Linux環境と、定義済みの有限モデル・シナリオに限る。

## 参照する記録

| 対象 | 保存場所 |
|---|---|
| 固定済みのソフトウェアと実行手順 | [codex32](codex32/README.md) |
| 受入票19項目と判定 | [2026-12-16 独立検証](acceptance/v3.2/reviews/2026-12-16/review.json) · [HTML](acceptance/v3.2/reviews/2026-12-16/review.html) |
| 証拠原本・過去版・比較試験 | [review.zip](acceptance/v3.2/reviews/2026-12-16/review.zip) |
| 採用判断の対象 | [修正4件のパッチ](acceptance/v3.2/rc7-review.patch) · [識別情報](acceptance/v3.2/identity.json) · [全ファイル一覧](acceptance/v3.2/contents.sha256) |

独立検証で報告された回帰試験は426件成功。同梱287件、v3.0原版112件、RC2外部互換27件を合計した実行件数である。旧署名証拠140件は保存時点の再評価に一致した。署名対象のWorker隔離と永続サイトの中断復旧は同一環境で未実証。修正の正式採用、信頼基準とリリースの独立承認も未完了。

## 構成の基準

| Git参照 | 用途 |
|---|---|
| `baseline/v3.2-rc7-rebuild` | 受入パッチ適用前の配布原版 |
| `candidate/v3.2-4cabe169a902` | 受入対象の268ファイルと受入記録を特定する注釈付きタグ |
| `main` | 構成管理と受入履歴の追跡 |

候補識別子は `codex32/` の全268ファイルについて相対パス順に作成したハッシュ一覧のSHA-256である。GitコミットID、ZIPのハッシュ、ポリシーのハッシュは個別に扱う。

```text
4cabe169a9021b0e18ae10303ecacc3e9983c390048144acff47e8794605853c
```

## 手元で照合する

Linuxでリポジトリのルートから実行する。最初の照合で証拠原本、次の照合で識別子を確認し、全ファイルの一覧を再生成して照合する。作業用ファイルの混入も検出する。

```sh
set -eu
(cd acceptance/v3.2 && sha256sum --quiet -c SHA256SUMS)
echo '4cabe169a9021b0e18ae10303ecacc3e9983c390048144acff47e8794605853c  acceptance/v3.2/contents.sha256' | sha256sum -c -
(cd codex32 && sha256sum --quiet -c SHA256SUMS)
(cd codex32 && find . -type f -printf '%P\0' | LC_ALL=C sort -z | xargs -0 sha256sum) | cmp - acceptance/v3.2/contents.sha256
git diff --stat baseline/v3.2-rc7-rebuild candidate/v3.2-4cabe169a902 -- codex32/
```

## 426件の再現

Python 3.12と[依存パッケージ](codex32/requirements.txt)を用意した専用Linux環境を使う。ローカルHTTP、SQLite、子プロセスの実行が必要。例では一時ディレクトリで試験する。タグの作成や受入記録の更新だけでは試験結果は変わらない。

```sh
set -eu
repo="$PWD"
work=$(mktemp -d)
git archive candidate/v3.2-4cabe169a902 codex32 | tar -xf - -C "$work"
cd "$work"
unzip -q "$repo/acceptance/v3.2/reviews/2026-12-16/review.zip"
(cd acceptance-review && sha256sum --quiet -c SHA256SUMS)
unzip -q acceptance-review/v32-acceptance.zip
(cd v32-acceptance && sha256sum --quiet -c SHA256SUMS)
unzip -q v32-acceptance/original/v32rc7-review.zip
(cd v32rc7-review && sha256sum --quiet -c SHA256SUMS)
(cd v32rc7-review/inputs && sha256sum --quiet -c ../inputs.sha256)
tar -xzf v32rc7-review/inputs/codex-v3.tar.gz
unzip -q v32rc7-review/inputs/Codex-Design-Kit-3.2-RC2.zip -d rc2-original
cd codex32
python3 -I -B tools/check_all.py --v3-root ../codex-design --rc2-root ../rc2-original/codex32
python3 -I -B tools/verify_model.py --v3-root ../codex-design
```

## 受入の進め方

1. **候補確定**　責任者が修正4件の採否、期待値、信頼ポリシーを確認する。
2. **実機一貫検証**　同じ候補で6 UID、Worker隔離、署名・登録・公開、失効、永続サイトの復旧、控え付き監査を確認する。環境変更だけの場合は候補タグを維持する。
3. **配布確認と承認**　正式配布物との一致を確認し、独立した承認者が対象ハッシュ・証拠・判断の根拠を記録する。現時点で正式版タグとGitHub Releaseは未発行。

以後の測定は `acceptance/v3.2/reviews/` に実行を区別できる新しいディレクトリを作り、既存の記録を残す。候補の変更が必要になった場合は別ブランチとプルリクエストで差分を確認する。署名秘密鍵、実験用の永続ボリューム、非公開の台帳、ログイン情報をGitに含めない。
