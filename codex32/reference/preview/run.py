"""Generate deterministic experimental evidence. Deliberately faulty examples must fail."""
import argparse
import hashlib
import json
import sys
from pathlib import Path
from html import escape
from lab.model import ROOT,sha,fixtures
from lab.mutations import comparison,campaign
from lab.service import MODES
from lab.conformance import suite

LABELS=dict(correct='正常実装',stale='古い許可で更新',wrong_reply='応答だけ誤る',
            missing_write='更新なしで成功応答',extra_notice='通知を余分に登録',
            publish_restore='公開後に復元',double_apply='再送で二重更新')


def save(folder,name,obj):
    (folder/name).write_bytes((json.dumps(obj,ensure_ascii=False,indent=2,sort_keys=True)+'\n').encode())


def summary(ref,mutation,runs):
    body="""<!doctype html><html lang="ja"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>配送先変更の検証 | 3.1 Preview</title>
<style>
body{background:#f3f6fa;color:#162d47;margin:0;font:15px/1.75 system-ui,sans-serif}
main{max-width:980px;margin:auto;padding:32px 4%}header{border-top:5px solid #00776d;padding-top:20px}
h1{font-size:clamp(23px,4vw,35px);margin:5px 0 12px}h2{font-size:21px;margin:32px 0 10px}
small,b{color:#007165;font-weight:700}td,th{text-align:left;padding:10px;border-bottom:1px solid #e1e8ef}
th{background:#173553;color:white;font-size:14px}section{overflow-x:auto}table{width:100%;background:white;border-collapse:collapse}
aside{display:flex;gap:12px;flex-wrap:wrap}aside div{flex:1;min-width:135px;background:#163957;color:white;padding:15px;border-radius:9px}
strong{font-size:24px;display:block}em{color:#a53519;font-weight:700;font-style:normal}
article{background:white;border-left:4px solid #008577;padding:12px 16px}code{font:13px monospace}
summary{cursor:pointer}details{padding:8px 10px;background:white;border-bottom:1px solid #ecf0f5}
pre{white-space:pre-wrap;word-break:break-all;font:13px/1.6 monospace}
</style><main><header><small>CODEX DESIGN KIT　/　3.1 PREVIEW　　REQ-014</small>
<h1>出荷後の変更を、どの時点で検出できるか</h1>
<p>配送先変更に限定した独立実験。会話から復元した仕様と専用の参照検証器を使用。旧配布版の再実行、実サービスの検証、統合承認は対象外です。</p></header>"""
    n=len(runs[0]['cases'])
    passed=sum(c['status']=='PASS' for c in runs[0]['cases'])
    failures=sum(r['status']=='FAIL' for r in runs[1:])
    body+=f"""<aside><div>異常モデルの検出<strong>{mutation['detected']} / {mutation['total']}</strong></div>
<div>正常実装の合格<strong>{passed} / {n}</strong></div><div>異常実装の検出<strong>{failures} / {len(runs)-1}</strong></div></aside>
<h2>01　仕様の検出力</h2>
<p>通常の確定操作だけを検査すると、その外で起きた変更を見逃します。下表の数値はすべての経路が正しく完了する入力数です。各列の判定条件は試験中に固定しました。</p>
<section><table><tr><th>モデル</th><th>元の条件</th><th>FREEZE 追加</th><th>独立した履歴検査も追加</th></tr>"""
    def tag(r):
        if r['status']=='BLOCKED':
            return '保留'
        text=('合格' if r['status']=='PASS_MODEL_ONLY' else '違反')+f"　{r['must_correct']}/4"
        return ('<b>'+text+'</b>') if r['status']=='PASS_MODEL_ONLY' else ('<em>'+text+'</em>')
    rows=mutation['mutants']
    for i,label in enumerate(['正常','14　公開後に復元','16　確定直前の更新']):
        m=rows[i-1]['with_monitor'] if i else mutation['normal']
        body+=f'<tr><td>{label}</td><td>{tag(ref[i]["report"])}</td><td>{tag(ref[i+3]["report"])}</td><td>{tag(m)}</td></tr>'
    body+=f"""<tr><td>17　住所と凍結値を同時更新</td><td>対象外</td><td>{tag(rows[2]['model_only'])}</td><td>{tag(rows[2]['with_monitor'])}</td></tr></table></section>
<p>第17ケースでは、検証器が出荷直前に記録した住所を使います。候補が凍結値を変更しても、検証器の観測値は変わりません。</p>
<h2>02　HTTP と SQLite の実測</h2>
<p>4入力の基本操作に、許可と更新の間の出荷、更新後の出荷、同一要求の再送を加えた7シナリオを各実装で実行しました。</p>
<section><table><tr><th>同梱サンプル</th><th>判定</th><th>不一致の件数</th><th>相違した観測項目</th></tr>"""
    for r in runs:
        diffs=[c for c in r['cases'] if c['status']=='FAIL']
        fields=sorted({k for d in diffs for k in d['diff']})
        body+=f"""<tr><td>{LABELS[r['mode']]}</td><td><code>{r['status']}</code></td>
<td>{len(diffs)} / {len(r['cases'])}</td><td><code>{escape(', '.join(fields)) or 'なし'}</code></td></tr>"""
    target=next(t for t in next(r for r in runs if r['mode']=='publish_restore')['cases'] if t['case']['schedule']=='ship_between')
    body+='</table></section><h2>03　別接続から確認した途中の住所</h2>'
    actual=target.get('actual',{})
    if 'concurrent_read' in actual:
        body+='<article>'
        for label,k in [('出荷直後','mid'),('別接続で読み取り','concurrent_read'),('応答後','after')]:
            row=actual[k]['orders'][0]
            body+=f'<div>{label}　<code>{escape(row[1])} / {escape(row[2])}</code></div>'
        body+='</article><p>応答と最終行だけでは途中の変更が分かりません。DB の更新履歴と、別接続による確定済みの値の読み取りで確認しました。</p>'
    else:
        body+='<p>観測できませんでした。</p>'
    body+='<h2>04　異常モデルごとの反例</h2>'
    for x in rows:
        info=x['with_monitor']['errors']
        body+=f'<details><summary>{x["id"]}　{escape(x["label"])}　{escape(x["classification"])}</summary><pre>{escape(json.dumps(info,ensure_ascii=False,indent=2))}</pre></details>'
    return body+'<p>EQ は意味を変えない対照です。選定した異常例の件数は一般の不具合検出率を表しません。統合判定は BLOCKED です。</p></main></html>\n'


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,default=ROOT/'results')
    args=parser.parse_args()
    out=args.output
    out.mkdir(parents=True,exist_ok=True)
    ref=comparison()
    mut=campaign()
    save(out,'six.json',ref)
    save(out,'mutations.json',mut)
    if mut['status']!='PASS':
        print('BLOCKED: mutation campaign')
        return 2
    runs=[]
    for name in MODES:
        r=suite(name)
        runs.append(r)
        save(out,name+'.json',r)
        print(name,r['status'],sum(x['status']=='FAIL' for x in r['cases']),'mismatches')
    (out/'review.html').write_bytes(summary(ref,mut,runs).encode())
    ok=([x['report']['status'] for x in ref]==['PASS_MODEL_ONLY']*4+['FAIL']*2
        and [r['status'] for r in runs]==['PASS_IMPLEMENTATION']+['FAIL']*6
        and all(len(r['cases'])==7 for r in runs))
    inputs=[p for d in ['lab','spec'] for p in (ROOT/d).glob('*') if p.is_file()]+[ROOT/'run.py']
    output=[out/f'{k}.json' for k in [*MODES,'mutations','six']]+[out/'review.html']
    save(out,'manifest.json',dict(format='order-lab-1',integration='BLOCKED',
      fixture_expectations_met=ok,original_v3='NOT_RUN',mutation=mut['status'],
      inputs={p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs},
      outputs={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in output}))
    return 0 if ok else (2 if any(r['status']=='BLOCKED' for r in runs) else 1)

if __name__=='__main__':
    sys.exit(main())
