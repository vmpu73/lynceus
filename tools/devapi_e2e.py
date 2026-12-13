#!/usr/bin/env python3
"""Device API 실측 점검: 목록(app/devapi.CAT)의 모든 API를 연결된 랩 장비에 GET으로 한 번씩 실행하고 결과를 표로 남긴다.
쓰는 호출은 없다(NSX · vCenter GET, vSphere RetrievePropertiesEx). 응답 본문은 저장하지 않는다.

  NT_DATA=<데이터 폴더 사본> python3 tools/devapi_e2e.py [--json out.json] [--src nsx,edge,vc,esx]
"""
import json, os, re, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'app'))
from store import Store
from hub import Hub
import devapi as DA


def main():
    a = sys.argv[1:]; out = a[a.index('--json') + 1] if '--json' in a else None
    only = set(a[a.index('--src') + 1].split(',')) if '--src' in a else set(DA.SRCS)
    S = Store(os.environ['NT_DATA']); H = Hub(S, S.get('target')); H.restore(); D = DA.DevApi(S, lambda: H)
    devs = D.devices(); idx = H.idx
    pick = {'nsx': devs['nsx'][0]['id'], 'vc': devs['vc'][0]['id'] if devs['vc'] else None,
            'edge': next((x['id'] for x in idx.values() if x['kind'] == 'edge' and not x.get('error') and any(c.get('kind') == 'sr' for c in x.get('children', []))), None),
            'esx': next((x['id'] for x in idx.values() if x['kind'] == 'host' and x.get('vc') and x.get('mo') and not x.get('error')), None)}
    print('devices:', {k: (idx[v]['name'] if v in idx else v) for k, v in pick.items()})
    spec = {}
    for s in ('nsx', 'edge', 'vc'):
        if s in only and pick[s]:
            t0 = time.time(); z = D.spec(s, pick[s]); spec[s] = [re.compile('^' + re.sub(r'\\\{[^}]+\\\}', '[^/]+', re.escape(r['p'])) + '$') for r in z['rows']]
            print('spec %-4s %5d GET paths from %s (version %s) in %.1f s' % (s, len(z['rows']), z['from'], z['ver'], time.time() - t0))
    R, cache = [], {}
    for c in DA.cat():
        s = c['src']
        if s not in only: continue
        dev = pick[s]; row = {'id': c['id'], 'src': s, 'title': c['t'], 'tpl': c['path']}
        if not dev: row.update(res='SKIP', why='no device'); R.append(row); continue
        auto = D.target(s, dev).get('auto') or {}; vals = dict(auto)
        try:
            for k in c['ph']:
                if k in vals: continue
                if (s, k) not in cache: cache[(s, k)] = D.args(s, dev, k)
                L = cache[(s, k)]
                if not L: raise LookupError('no value for {%s} in the lab' % k)
                vals[k] = L[0][0]
            path = DA.fill(c['path'], vals)
        except LookupError as e: row.update(res='SKIP', why=str(e)); R.append(row); print('SKIP %-50s %s' % (c['id'], e)); continue
        row['path'] = path
        if s in spec: row['in_spec'] = any(x.match(path.split('?')[0]) for x in spec[s] + (spec.get('nsx', []) if s == 'edge' else []))
        try:
            r = D.run('e2e', s, dev, path)
            ok = r['status'] == 200 and not r.get('error'); row.update(res='PASS' if ok else 'FAIL', status=r['status'], ms=r['ms'], bytes=r['bytes'], next=bool(r.get('next')),
                                                                         why='' if ok else (r.get('error') or json.dumps(r.get('json') or r.get('text'))[:240]))
        except Exception as e: row.update(res='FAIL', why='%s: %s' % (type(e).__name__, e))
        R.append(row); print('%-4s %-50s %s %s %s' % (row['res'], c['id'], row.get('status', ''), row.get('ms', ''), ('' if row.get('in_spec', True) else 'NOT-IN-SPEC ') + row.get('why', '')[:160]))
    n = {k: sum(r['res'] == k for r in R) for k in ('PASS', 'FAIL', 'SKIP')}; print(n)
    if out: json.dump({'t': time.time(), 'devices': pick, 'summary': n, 'rows': R}, open(out, 'w'), indent=1, ensure_ascii=False)
    return 1 if n['FAIL'] else 0


if __name__ == '__main__': sys.exit(main())
