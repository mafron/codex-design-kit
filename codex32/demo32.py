"""Reproduce good, stale, revoked and simultaneous-rollback outcomes in temporary copies."""
import argparse
from html import escape
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory

from audit import audit, require
from audit32 import verify
from conformance.publication import encode
from issuer import init, issue


def exercise(out):
    out.mkdir(parents=True,exist_ok=False)
    with TemporaryDirectory() as tmp:
        t=Path(tmp)
        r,a,k=t/'reports',t/'anchor',t/'private'
        init(r,a,k)
        first=issue(r,a,k)
        require(first['pointer']['status']=='PASS','FIRST_FAILED')
        archive=t/'old'
        shutil.copytree(r,archive)
        shutil.copytree(a,t/'old-anchor')
        second=issue(r,a,k)
        require(second['pointer']['status']=='PASS','SECOND_FAILED')
        good=verify(r,a,True)
        # Only export public data, never a key or lock file.
        for src in (r,a):
            shutil.copytree(src,out/src.name,ignore=shutil.ignore_patterns('.writer.lock'))
        pointer=r/'latest-success.json'
        saved=pointer.read_bytes()
        pointer.write_bytes((archive/pointer.name).read_bytes())
        legacy=[audit(r,name) for name in ('latest.json','latest-success.json')]
        stale=verify(r,a,True)
        pointer.write_bytes(saved)
        tail=verify(archive,a,True)
        both=verify(archive,t/'old-anchor',True)
        issue(r,a,k,negative=True)
        blocked=verify(r,a)
        history=verify(r,a,True)
        issue(r,a,k,revoke=second['run_id'],reason='Demonstration only')
        revoked=verify(r,a,True)
        results=dict(normal=good,v31_repointed=legacy,repointed=stale,
                     old_reports=tail,old_reports_and_old_anchor=both,
                     later_blocked=blocked,success_after_blocked=history,revoked=revoked)
        require(good['status']=='PASS' and good['cases']==70
                and legacy[0]['run_id']!=legacy[1]['run_id']
                and all(x['status']=='PASS' and x['cases']==70 and
                        x['semantic_cases_sha256']==good['semantic_cases_sha256'] for x in legacy)
                and stale['code']=='STALE_SUCCESS_POINTER' and stale['signature']=='VALID'
                and tail['code']=='LOG_LENGTH_MISMATCH' and both['status']=='PASS'
                and blocked['code']=='INVALID_HISTORY_CONFIGURATION'
                and history['status']=='PASS' and history['historical']
                and revoked['code']=='RUN_REVOKED','UNEXPECTED_DEMO_VERDICT')
        (out/'results.json').write_bytes(encode(results))
        (out/'review.html').write_text(render(results),encoding='utf-8')
        return results


def render(data):
    good=data['normal']
    old=data['old_reports_and_old_anchor']
    html="""<!doctype html><html lang="ja"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>証拠の鮮度 | Codex Design Kit 3.2 Preview</title>
<style>
*{box-sizing:border-box}body{background:#f4f6f7;color:#173346;margin:0;font:16px/1.75 system-ui,sans-serif}
main{max-width:980px;margin:auto;padding:32px 5%}header{background:#102d40;border-radius:16px;padding:30px 5%;color:white}
header small{letter-spacing:.12em;color:#8ce3d7;font-weight:700}h1{line-height:1.35;font-size:clamp(24px,4vw,36px);margin:14px 0}
h2{font-size:21px;margin:30px 0 10px}p{margin:6px 0}section{display:grid;grid-template-columns:1fr 1fr;gap:15px}
article{background:white;padding:16px 22px;border-top:4px solid #198477;border-radius:5px}
article:first-child{border-color:#9caeb6}strong{color:#006c60}code{font:14px/1.6 monospace;overflow-wrap:anywhere}
table{width:100%;border-collapse:collapse;text-align:left;background:white}
th,td{padding:11px 13px;border-bottom:1px solid #dfe7ea}th{background:#dfebee;font-size:14px}
aside{margin:26px 0 14px;background:#fff2df;color:#763b09;border-radius:10px;padding:16px 22px}
footer{color:#4f666f;font-size:14px}b{font-weight:700}td:nth-child(2){font-weight:700}
@media(max-width:680px){section{grid-template-columns:1fr}main{padding:16px 3%}td,th{padding:8px 5px;font-size:13px}td code{font-size:11px}}
@media print{main{padding:0}body{font-size:12px}header{color:#173346;background:white;padding:0}header small{color:#177a72}h2{margin-top:16px}td,th{padding:6px}}
</style><main><header><small>CODEX DESIGN KIT　/　3.2 PREVIEW</small>
<h1>署名が有効でも、最新とは限らない</h1>
<p>同じ70件に合格した実行 A と B を用意し、B の後に成功参照だけを A に戻しました。新しい監査では、台帳から求めた直近の成功と参照先の違いを検出しました。</p></header>"""
    html+=f"""<h2>実行順と監査結果</h2><section><article>01　先の成功 A<br><code>{old['run_id']}</code>
    <p>差し替え後の成功参照</p></article><article>02　直近の成功 B<br><code>{good['run_id']}</code>
    <p>台帳から確定した成功参照</p></article></section>
    <p>両実行に共通する検証内容の SHA-256<br><code>{good['semantic_cases_sha256']}</code></p>
    <h2>配送先変更サンプルでの実測</h2><table><tr><th>条件</th><th>判定</th><th>観測内容</th></tr>"""
    rows=[('通常の公開鍵監査',good,'70件を再評価し一致'),
          ('成功参照を A に戻す • v3.1',data['v31_repointed'][1],'A と B は個別に合格'),
          ('成功参照を A に戻す • v3.2',data['repointed'],None),
          ('証拠一式だけを A に戻す',data['old_reports'],None),
          ('B の後に設定不正で実行',data['later_blocked'],None),
          ('保留後に B を過去の成功として照会',data['success_after_blocked'],'historical = true'),
          ('B を失効して成功を照会',data['revoked'],None),
          ('証拠と外部の基準をともに A に戻す',old,'検出不能。下記の制約を参照')]
    for label,result,text in rows:
        info=escape(text) if text else '<code>'+escape(result['code'])+'</code>'
        html+=f"<tr><td>{label}</td><td>{result['status']}</td><td>{info}</td></tr>"
    return html+"""</table><aside><b>この試作で保証できる範囲</b>
    <p>公開鍵と台帳末尾を保持する head.json まで過去に戻すと、古い成功を受理します。本番では、独立した管理者が最新の基準を保護し、監査時に取得できる仕組みが必要です。</p></aside>
    <footer>同一端末での実証 ｜ Ed25519 ｜ 同梱エンジン ｜ 統合承認 BLOCKED<br>
    PASS は回帰試験の期待判定との一致を表します。監査時にモデル探索を再実行していません。</footer></main></html>"""


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out',required=True,type=Path)
    data=exercise(parser.parse_args().out)
    for name,result in data.items():
        if isinstance(result,dict):
            print(name,result['status'],result.get('code',''))
