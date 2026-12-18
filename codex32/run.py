"""Generate reproducible evidence. A zero exit code means the test expectations matched."""
import argparse
from html import escape
import json
from pathlib import Path
import sys
from applications.order import MODES
from conformance.comparison import ROOT,sha,validator,compare_http,strict_json
from conformance.runner import run
from engine31.backend import select
from engine31.history import compile_history, load_history, HistoryError, blocked_history
from mutation.campaign import matrix,fixtures
from rc2_checks import exercise
from conformance.publication import Attempt,writer,archive_flat
from conformance.comparison import assess,binding
from copy import deepcopy

LABELS=['正常','再判定の欠落','誤った応答','書き込み省略','通知重複','公開後の復元',
        '二重処理','真偽値の応答','取引内の復元','ロールバック']
COUNTS=[0,1,3,4,3,1,1,7,1,0]


def page(reports,rows,backend,probes):
    doc="""<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>3.1 ｜ モデルと実装の適合性</title><style>
body{background:#f4f6f9;color:#18314a;font:15px/1.7 system-ui,sans-serif;margin:0}
main{max-width:980px;margin:auto;padding:34px 4%}h1{font-size:clamp(22px,4vw,32px);margin:10px 0}
small,b{color:#006a61;font-weight:700}h2{font-size:20px;margin-top:28px}
table{width:100%;border-collapse:collapse;background:white}td,th{padding:9px 12px;text-align:left;border-bottom:1px solid #dce4eb}
th{background:#183655;color:white}section{overflow:auto}code{font:13px monospace}
article{background:white;padding:14px 20px;border-left:4px solid #05796e}
details{background:white;margin:5px 0;padding:10px}summary{cursor:pointer}
pre{white-space:pre-wrap;font-size:13px}strong{color:#9c361a}
</style><main><small>CODEX DESIGN KIT　/　3.1　　REQ-014</small>
<h1>確定と取消を漏れなく観測できたか</h1>"""
    doc+='<p>モデル判定の実行元　<code>'+escape(backend)+'</code>。統合承認は BLOCKED。数値は同梱の試験集合の結果です。</p>'
    history=probes['history']
    invalid=history['invalid']
    detected=sum(x['result'].get('code')=='INVALID_HISTORY_CONFIGURATION' for x in invalid)
    routes=probes['routes']
    replay=probes['replay']
    doc+=f'<article>不正な設定の拒否　<b>{detected} / {len(invalid)}</b>　　確定・取消の観測　<b>{sum(t["verified"] for t in routes)} / 6</b>　　不完全な証拠の検出　<b>{sum(t["coverage"]=="BLOCKED" for t in replay.values())} / 6</b></article>'
    doc+='<h2>01　SQLite の境界記録</h2><section><table><tr><th>経路</th><th>操作</th><th>記録数</th><th>別接続での住所</th></tr>'
    for item in routes:
        snapshots=item['observation']['boundaries']
        address=snapshots[0]['db']['orders'][0][2] if snapshots else '観測不能'
        doc+=f'<tr><td>{item["route"]}</td><td>{item["operation"]}</td><td>{len(snapshots)}</td><td>{escape(address)}</td></tr>'
    doc+='</table></section><h2>02　中間の記録を削除した場合</h2>'
    if 'delete' in replay:
        codes=[x['code'] for x in replay['delete']['issues']]
        doc+='<article>観測の判定　<strong>'+replay['delete']['coverage']+'</strong>　<code>'+escape(' / '.join(codes))+'</code></article>'
        doc+='<p>DBの更新履歴の差は残ります。途中の住所を別接続で読んだ証拠が欠けたため、公開状態の違反については判定を保留します。</p>'
    else:
        doc+='<p>再生に必要な記録が不足しています。</p>'
    doc+='<h2>03　履歴監視の効果</h2>' 
    doc+=f'<p>参照検証器との一致は {sum(r["match"] for r in rows)} / {len(rows)} パターン。各パターンで4入力の4指標と判定を照合しました。</p>'
    for enabled in (False,True):
        n=sum(r['status']=='FAIL' for r in rows if r['history']==enabled and r['name'].startswith('M'))
        doc+=f'<article>{"独立履歴あり" if enabled else "FREEZE のみ"}　<b>{n} / 9</b> 件の異常モデルを検出</article>'
    m17=next(r for r in rows if r['history'] and r['name']=='M17')
    doc+='<details><summary>第17ケース　住所と凍結値を同時に変更したときの代表反例</summary><pre>'+escape(json.dumps(m17['errors'],ensure_ascii=False,indent=2))+'</pre></details>'
    doc+='<h2>04　HTTP・SQLite の実行結果</h2><p>基本4入力、出荷との競合、更新後の出荷、再送をそれぞれ検査しました。異常を注入した実装は FAIL が期待結果です。</p>'
    doc+='<section><table><tr><th>実装</th><th>実測</th><th>不一致 / 7</th><th>診断</th></tr>'
    for label,r in zip(LABELS,reports):
        codes=sorted({issue['code'] for case in r['cases'] for issue in case['issues']})
        count=sum(t['status']=='FAIL' for t in r['cases'])
        doc+=f'<tr><td>{label}</td><td><code>{r["status"]}</code></td><td>{count}</td><td><code>{", ".join(codes) or "—"}</code></td></tr>'
    doc+='</table></section><h2>05　DB の履歴と外部公開の違い</h2>'
    doc+='<section><table><tr><th>試験</th><th>境界ごとの別接続の読み取り</th><th>残った更新行数</th></tr>'
    for j in (0,8,5,9):
        x=next(t for t in reports[j]['cases'] if t['case']['schedule']=='ship_between')
        if 'observed' not in x:
            doc+='<tr><td>'+LABELS[j]+'</td><td>観測不能</td><td>—</td></tr>'
            continue
        obs=x['observed']
        timeline=' → '.join(item['boundary']+' '+item['db']['orders'][0][2] for item in obs['observation']['boundaries'])
        doc+=f'<tr><td>{LABELS[j]}</td><td><code>{escape(timeline)}</code></td><td>{len(obs["after"]["changes"])}</td></tr>'
    doc+='</table></section><p>出荷更新も1行に数えます。取引内の復元は変更履歴の差として検出します。別接続で確定済みの不正変更を観測したときだけ PUBLISHED_CHANGE を付けます。</p>'
    doc+='<article>観測対象は計測用の接続経由の確定・取消直後と指定された読み取り時点です。接続外の書き手や観測間の全状態は保証しません。HTTP の応答と DB の契約はサンプル向けの仮定です。</article></main></html>\n'
    return doc


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--v3-root',type=Path)
    p.add_argument('--out',type=Path,default=ROOT/'reports')
    p.add_argument('--history',type=Path,help='Required history rules. Defaults to spec/history.json.')
    opts=p.parse_args()
    with writer(opts.out):
        archive_flat(opts.out)
        attempt=Attempt(opts.out)
        try:
            return perform(opts,attempt)
        except (Exception,KeyboardInterrupt) as exc:
            error=attempt.publish(dict(status='BLOCKED',code='RUN_INTERRUPTED' if isinstance(exc,KeyboardInterrupt)
                                    else 'EXECUTION_ERROR',detail=type(exc).__name__+': '+str(exc)[:400],
                                    implementation=attempt.phase))
            print(json.dumps(error,ensure_ascii=False))
            return 2


def perform(opts,attempt):
    save=attempt.save
    backend=select(opts.v3_root)
    try:
        # One validated snapshot for comparison, implementation and evidence.
        rules=load_history(opts.history)
        compiled=compile_history(fixtures()[0],rules)
    except HistoryError as exc:
        error=blocked_history(exc)
        error=attempt.publish(error)
        print(json.dumps(error,ensure_ascii=False))
        return 2
    rows=matrix(backend,source=lambda: rules)
    save('differential.json',rows)
    save('instrumented-spec.json',compiled)
    if not all(r['match'] for r in rows):
        attempt.publish(dict(status='BLOCKED',code='DIFFERENTIAL_MISMATCH',
                             implementation='NOT_RUN',backend=backend.__module__,expectations_met=False))
        print('BLOCKED: differential mismatch')
        return 2
    replay=[]
    prev=strict_json((ROOT/'reference/preview/results/correct.json').read_bytes())
    for t in prev['cases']:
        a=t['actual']['responses']
        for response in a:
            response['body']['updated']=bool(response['body']['updated'])
        e=t['expected']['responses']
        replay.append(dict(case=t['case']['id'],legacy_equal=e==a,issues=compare_http(e,a,'api.schema.json')))
    save('replay.json',replay)
    reports=[]
    ok=all(t['legacy_equal'] and any(e['code']=='API_SCHEMA' for e in t['issues']) for t in replay)
    attempt.phase="PARTIAL"
    for name,count in zip(MODES,COUNTS,strict=True):
        r=run(name,backend,source=lambda: rules,run_id=attempt.run_id)
        validator('evidence31.schema.json').validate(r)
        reports.append(r)
        save(name+'.json',r)
        failed=sum(t['status']=='FAIL' for t in r['cases'])
        ok &= failed==count and len(r['cases'])==7 and r['status']==('FAIL' if count else 'PASS_IMPLEMENTATION')
        print(name,r['status'],failed,'mismatches')
    probes=exercise(reports,backend)
    ok &= probes['expectations_met']
    save('rc2-checks.json',probes)
    by_id={item['case']['id']:item for item in reports[0]['cases']}
    single=by_id['admin-pending-single']
    replay=by_id['admin-pending-replay']
    swapped=deepcopy(single['observed'])
    swapped['observation']=deepcopy(replay['observed']['observation'])
    issues=assess(single['expected'],swapped,binding())
    detected={'CASE_MISMATCH','SCHEDULE_MISMATCH','OBSERVATION_INCOMPLETE'}<={i['code'] for i in issues}
    save('mix-check.json',dict(run_id=attempt.run_id,source=replay['case']['id'],
              target=single['case']['id'],issues=issues,detected=detected))
    ok &= detected
    blocked=any(r['status']=='BLOCKED' for r in reports)
    state='BLOCKED' if blocked else ('PASS' if ok else 'FAIL')
    summary=dict(backend=backend.__module__,original_v3=bool(opts.v3_root),
             status=state,implementation='PARTIAL' if blocked else 'EXECUTED',
             matched_patterns=sum(t['match'] for t in rows),metric_comparisons=352,
             rc2_checks=probes['expectations_met'],checks_digest=sha(probes),mix_detected=detected,
             scenarios=sum(len(r['cases']) for r in reports),expectations_met=ok,
             evidence={r['mode']:sha(r) for r in reports},integration='BLOCKED')
    html=page(reports,rows,backend.__module__,probes)
    message='別ケースの観測証拠を検出' if detected else '証拠混在の検査に失敗'
    html=html.replace('</main>',f'<article>通常更新と再送の入れ替え試験　{message}</article></main>')
    attempt.publish(summary,html)
    print(attempt.run_id,state)
    return 2 if blocked else (0 if ok else 1)


if __name__=='__main__':
    sys.exit(main())
