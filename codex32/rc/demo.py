"""A reproducible comparison. Only publish public material at sequence 2."""
from pathlib import Path
from tempfile import TemporaryDirectory
import shutil
from core import need,call,write
from client import setup,publish,serving,audit_live,archived


def demo(out):
    out.mkdir(parents=True,exist_ok=False)
    with TemporaryDirectory() as tmp:
        t=Path(tmp)
        base=t/'system'
        pub=base/'public'
        trust=base/'trust.json'
        setup(base)
        a=publish(base)
        need(a['status']=='PASS','FIRST_FAILED')
        old=t/'old'
        shutil.copytree(base,old)
        b=publish(base)
        need(b['status']=='PASS','SECOND_FAILED')
        data={}
        floor=out/'receipt.json'
        with serving(base/'witness') as port:
            normal=audit_live(pub,trust,port)
            need(normal['status']=='PASS' and normal['cases']==70,'NORMAL_FAILED')
            data['normal']=normal
            write(floor,normal['receipt'])
            shutil.copytree(pub,out/'public')
            shutil.copyfile(trust,out/'trust.json')
            data['offline']=archived(out/'public',out/'trust.json',floor)
            snap=old/'public'
            data['preview']=call('worker.py',['replay',snap/'reports',snap/'anchor'],dict(last=True))
            data['local_rollback']=audit_live(snap,trust,port,True)
            with serving(old/'witness') as past:
                data['all_rollback']=audit_live(snap,trust,past,True)
                data['floor']=audit_live(snap,trust,past,True,floor)
            target=pub/'reports'/'latest-success.json'
            original=target.read_bytes()
            target.write_bytes((snap/'reports'/target.name).read_bytes())
            data['pointer']=audit_live(pub,trust,port,True)
            target.write_bytes(original)
            publish(base,negative=True)
            data['blocked']=audit_live(pub,trust,port)
            data['historical']=audit_live(pub,trust,port,True,floor)
            publish(base,target=b['run_id'],reason='RC demo')
            data['revoked']=audit_live(pub,trust,port,True,floor)
        expected=dict(normal='PASS',offline='LIVE_WITNESS_REQUIRED',preview='PASS',
                      local_rollback='ANCHOR_ROLLBACK',all_rollback='PASS',
                      floor='WITNESS_ROLLBACK',pointer='STALE_SUCCESS_POINTER',
                      blocked='INVALID_HISTORY_CONFIGURATION',historical='PASS',
                      revoked='RUN_REVOKED')
        for name,value in expected.items():
            row=data[name]
            need(row.get('code',row['status'])==value,'UNEXPECTED_'+name.upper())
        need(data['historical']['historical'] and data['offline']['cases']==70 and
             data['preview']['semantic_cases_sha256']==normal['semantic_cases_sha256'],'REPLAY_FAILED')
        write(out/'results.json',data)
        (out/'review.html').write_text(html(data),encoding='utf-8')
    return dict(status='DEMO_COMPLETED',checks=len(expected),integration='BLOCKED',
                witness_rollback_without_floor='UNDETECTED')


def html(d):
    from html import escape
    rows=[
        ('normal','通常のオンライン監査','70件の再評価に一致'),
        ('pointer','成功参照だけを A に戻す',''),
        ('preview','証拠と基準を A に戻す · Preview','以前の成功を受理'),
        ('local_rollback','証拠と基準を A に戻す · RC',''),
        ('all_rollback','照合先も A に戻す · 控えなし','古い成功を受理。検出不能'),
        ('floor','照合先も A に戻す · B の控えあり',''),
        ('blocked','B の後に不正設定で実行',''),
        ('historical','保留後に B を履歴として照会','historical = true'),
        ('revoked','失効後の B を照会',''),
        ('offline','公開資料だけで再評価','70件一致。鮮度は不明')]
    s="""<!DOCTYPE html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>証拠と最新状態の照合 ｜ Codex Design Kit 3.2 RC</title>
    <style>*{box-sizing:border-box}body{margin:0;background:#f2f5f6;color:#193747;font:15px/1.7 system-ui,sans-serif}
    main{max-width:1000px;padding:30px 4%;margin:auto}header{background:#132f44;border-radius:15px;padding:24px 5%;color:white}
    small{letter-spacing:.13em;color:#79ded0;font-weight:bold}h1{margin:12px 0 8px;font-size:clamp(22px,4vw,34px);line-height:1.35}
    p{margin:4px 0}h2{font-size:20px;margin:22px 0 8px}svg{width:100%;height:auto;display:block;margin:12px auto}
    table{width:100%;background:white;border-collapse:collapse;text-align:left}th,td{padding:9px 11px;border-bottom:1px solid #d9e3e8}
    th{background:#dce8ec;color:#18364b}td:nth-child(2){font-weight:bold}code{font-size:13px;overflow-wrap:anywhere}
    tr.warn,aside{background:#fff0d8;color:#813e12}aside{padding:12px 18px;margin:18px 0;border-radius:10px}
    footer{color:#4d697a;font-size:13px}@media(max-width:620px){main{padding:10px 2%}td,th,code{font-size:11px;padding:5px 3px}}
    @media print{main{padding:0}header{background:none;color:#152c39;padding:0}h1{font-size:22px}th,td{padding:5px}body{font-size:12px}}
    </style><main><header><small>CODEX DESIGN KIT　/　3.2 RC</small>
    <h1>どこまで巻き戻すと、古い成功が通るか</h1>
    <p>同じ70件に成功した実行 A と B を使い、証拠・照合先・監査側の控えを別々に戻して検査しました。</p></header>
    <svg viewBox="0 0 840 184" role="img" aria-label="公開資料がAに戻っても照合先Bが検出する。照合先までAに戻った場合は監査側の控えBで検出する">
    <g font-family="system-ui" font-size="17" fill="#15374b" text-anchor="middle">
    <text x="127" y="29">公開資料と基準</text><text x="420" y="29">別プロセスの台帳</text><text x="713" y="29">監査側の控え</text>
    <path stroke="#71889a" stroke-width="2" d="M127 71H713 M127 144H713"/>
    <g fill="#fff" stroke="#b3cad3"><rect x="8" y="45" width="238" height="52" rx="9"/><rect x="594" y="45" width="238" height="52" rx="9"/>
    <rect x="8" y="118" width="238" height="52" rx="9"/><rect x="301" y="118" width="238" height="52" rx="9"/></g>
    <g fill="#0e706b"><rect x="301" y="45" width="238" height="52" rx="9"/><rect x="594" y="118" width="238" height="52" rx="9"/></g>
    <text x="127" y="77">A に復元</text><text x="420" y="77" fill="white">B を保持 → 検出</text><text x="713" y="77">不要</text>
    <text x="127" y="150">A に復元</text><text x="420" y="150">A に復元</text><text x="713" y="150" fill="white">B を保持 → 検出</text></g></svg>
    <h2>10条件の実測</h2><table><tr><th>操作</th><th>監査判定</th><th>診断・解釈</th></tr>"""
    for name,label,note in rows:
        result=d[name]
        state=escape(result['status'])
        info=escape(note) if note else '<code>'+escape(result['code'])+'</code>'
        css=' class="warn"' if name in ('all_rollback','preview') else ''
        s+=f'<tr{css}><td>{label}</td><td>{state}</td><td>{info}</td></tr>'
    return s+"""</table><aside><b>残る境界</b><p>すべての記録を同じ過去に戻せる場合は検出できません。控えが示すのは、少なくともそこまで進んでいたという事実です。最新の連番には、独立して保護された照合先が必要です。</p></aside>
    <footer>同一端末・同一ユーザーでの実験 ｜ 署名用の鍵を役割別に分離 ｜ 統合承認 BLOCKED<br>
    監査時のモデル探索は未実施。署名済みの実行資料について、保存された観測結果から実装判定を再評価しました。</footer></main></html>"""
