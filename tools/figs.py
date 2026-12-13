"""문서 그림 2장: 통신 경로와 확인 항목, 연결 구조와 장비 접속 시점."""
import os
from playwright.sync_api import sync_playwright
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); K, G, B, L = '#1b2833', '#5b6b78', '#0b6ea8', '#c9d2da'
o = []
def T(x, y, s, z=15, w=400, c=K, a='middle'): o.append(f'<text x="{x}" y="{y}" font-size="{z}" font-weight="{w}" fill="{c}" text-anchor="{a}">{s}</text>')
def Rr(x, y, w, h, f='#fff', s=L, sw=1.3, d='', r=4): o.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{f}" stroke="{s}" stroke-width="{sw}" stroke-dasharray="{d}"/>')
def Ln(x, y, X, Y, c=G, w=1.8, d='', m=''): o.append(f'<line x1="{x}" y1="{y}" x2="{X}" y2="{Y}" stroke="{c}" stroke-width="{w}" stroke-dasharray="{d}" {m}/>')
# Gateway 글리프(저장소 밖 모듈에 기대지 않는다): 원 테두리 + 블록 화살표 4개(좌우 안쪽 · 상하 바깥), 원 안 글자 없음. static/guide.js router() 와 같은 치수
RING, SHAFT, HEAD, IN_ARM, OUT_ARM = 0.086, 0.21, 0.44, (0.76, 0.385, 0.16), (0.18, 0.57, 0.77)
def router_svg(cx, cy, r, color, fill='#FFFFFF'):
    sw = RING * r; g = ['<circle cx="%.1f" cy="%.1f" r="%.1f" fill="%s" stroke="%s" stroke-width="%.2f"/>' % (cx, cy, r - sw / 2, fill, color, sw)]
    for (dx, dy), (t, h, tip) in (((-1, 0), IN_ARM), ((1, 0), IN_ARM), ((0, -1), OUT_ARM), ((0, 1), OUT_ARM)):
        P = lambda d, w: (cx + dx * d * r - dy * w * r, cy + dy * d * r + dx * w * r)
        pts = [P(t, SHAFT / 2), P(h, SHAFT / 2), P(h, HEAD / 2), P(tip, 0), P(h, -HEAD / 2), P(h, -SHAFT / 2), P(t, -SHAFT / 2)]
        g.append('<path d="M%s Z" fill="%s"/>' % (' L'.join('%.1f %.1f' % p for p in pts), color))
    return '<g class="gw-glyph">' + ''.join(g) + '</g>'
def router(x, y, r=27, c=K): o.append(router_svg(x, y, r, c))
def wall(x, y, c=K, w=46, h=34):
    o.append(f'<g transform="translate({x-w/2},{y-h/2})" stroke="{c}" stroke-width="1.8" fill="#fff"><rect width="{w}" height="{h}"/>')
    for i in range(1, 4): o.append(f'<line x1="0" y1="{h*i/4}" x2="{w}" y2="{h*i/4}"/>')
    for i in range(4):
        for k in ((.33, .67) if i % 2 == 0 else (.17, .5, .83)): o.append(f'<line x1="{w*k}" y1="{h*i/4}" x2="{w*k}" y2="{h*(i+1)/4}"/>')
    o.append('</g>')
def lb(x, y, c=K):
    o.append(f'<g transform="translate({x},{y})" stroke="{c}" stroke-width="2" fill="#fff"><circle r="23"/><circle cx="-11" r="3" fill="{c}"/>')
    for dy in (-10, 0, 10): o.append(f'<path d="M-8,0 L8,{dy}" fill="none"/><circle cx="11" cy="{dy}" r="2.6" fill="{c}"/>')
    o.append('</g>')
def host(x, y, w=104, h=34, c=K):
    Rr(x - w/2, y - h/2, w, h, '#fff', c, 3)
    for i in range(4): o.append(f'<rect x="{x-w/2+12+i*8}" y="{y-8}" width="4.5" height="16" fill="{c}"/>')
    o.append(f'<circle cx="{x+w/2-16}" cy="{y}" r="4.5" fill="{c}"/>')
def switch(x, y, c=K, s=48):
    Rr(x - s/2, y - s/2, s, s, '#fff', c, 2.4, r=2)
    for i, d in enumerate((1, -1, 1, -1)):
        Y = y - 15 + i * 10; a, b = (x - 15, x + 15) if d > 0 else (x + 15, x - 15); Ln(a, Y, b, Y, c, 1.8); o.append(f'<path d="M{b},{Y} l{-7*d},-3.6 v7.2 z" fill="{c}"/>')
def cloud(x, y): o.append(f'<path transform="translate({x-46},{y-28})" d="M22,52 C4,52 2,30 18,28 C16,8 44,2 52,18 C66,10 80,20 76,32 C94,34 92,52 76,52 Z" fill="#eef1f4" stroke="{G}" stroke-width="2"/>')
def vm(x, y, t='VM'): Rr(x - 25, y - 21, 50, 42, '#fff', K, 2.2, r=2); T(x, y + 6, t, 15, 600)
def mgr(x, y, t): Rr(x - 92, y - 29, 184, 58, '#fff', K, 1.8); T(x, y + 6, t, 18, 600)
def dot(x, y, n): o.append(f'<circle cx="{x}" cy="{y}" r="12" fill="{B}"/>'); T(x, y + 5, n, 14, 700, '#fff')
MK = f'<defs><marker id="a" markerWidth="11" markerHeight="10" refX="9" refY="5" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="{G}"/></marker><marker id="b" markerWidth="11" markerHeight="10" refX="9" refY="5" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="{B}"/></marker></defs>'
def save(n, w, h, pg): 
    global o
    pg.set_viewport_size({'width': w, 'height': h}); pg.set_content(f'<meta charset=utf-8><style>body{{margin:0}}text{{font-family:Pretendard}}</style><svg width="{w}" height="{h}">{MK}<rect width="{w}" height="{h}" fill="#fff"/>{"".join(o)}</svg>'); pg.wait_for_timeout(500); pg.screenshot(path=f'{R}/docs/fig/{n}.png'); o = []
with sync_playwright() as p:
    b = p.chromium.launch(); pg = b.new_page(device_scale_factor=2)
    # ── 경로
    Y = 170; Rr(176, 66, 716, 190, '#f7f9fa', G, 1.6); T(192, 92, 'Edge 노드', 17, 700, K, 'start'); Rr(1020, 66, 470, 190, '#f7f9fa', G, 1.6); T(1036, 92, 'ESX 호스트', 17, 700, K, 'start')
    Ln(130, Y, 1400, Y, B, 3.2); cloud(84, Y); T(84, Y + 6, '외부', 16, 600); 
    X = [244, 366, 500, 634, 766, 956, 1088, 1226, 1430]
    switch(X[0], Y); T(X[0], 226, 'Uplink', 16, 600); router(X[1], Y); T(X[1], 226, 'Tier-0 SR', 16, 600); router(X[2], Y); T(X[2], 226, 'Tier-1 SR, NAT', 16, 600); wall(X[3], Y); T(X[3], 226, 'Gateway FW', 16, 600); lb(X[4], Y); T(X[4], 226, 'NSX LB', 16, 600)
    Rr(X[5] - 46, Y - 17, 92, 34, '#fff', B, 1.8, '5 4'); T(X[5], Y + 6, 'TEP 터널', 16, 600, B); switch(X[6], Y); T(X[6], 226, 'pNIC, VDS', 16, 600); wall(X[7], Y); T(X[7], 226, 'DFW', 16, 600); vm(X[8], Y); T(1330, Y - 12, 'vNIC', 15, 600)
    o.append(f'<rect x="1323" y="{Y-6}" width="13" height="13" fill="#fff" stroke="{K}" stroke-width="2"/>')
    for x, n in zip((X[0], X[1], X[2], X[3], X[4], X[5], X[6], X[7], 1330), '123456789'): dot(x, 284, n); Ln(x, 236 if x != X[5] else 190, x, 270, L, 1.4, '3 3')
    C = [('1', 'Uplink', ['처리량, pps, 드롭', '링크 상태', '패킷 캡처']), ('2', 'Tier-0 SR', ['HA 상태, BGP 이웃', '라우팅 테이블, ARP', '인터페이스 카운터']), ('3', 'Tier-1 SR, NAT', ['Active 노드', '적용된 NAT 룰', '인터페이스 패킷 캡처']), ('4', 'Gateway FW', ['세션 검색', '적용된 방화벽 룰', 'TCP 상태(SYN, EST 등)']), ('5', 'NSX LB', ['가상 서버 동시 연결, CPS', 'Pool 멤버 상태', 'nginx 프로세스 CPU']),
         ('6', 'TEP 터널', ['BFD 세션 상태', 'TEP 간 MTU 시험', '캡슐화된 패킷 캡처']), ('7', 'pNIC, VDS', ['처리량, 드롭률', '물리 NIC 통계', 'esxtop 네트워크']), ('8', 'DFW', ['VM별 세션', '적용된 방화벽 룰', '필터 전후 패킷 캡처']), ('9', 'vNIC, VM', ['CPU 대기, 메모리', '디스크 지연', 'vNIC 패킷 캡처'])]
    for i, (n, t, L_) in enumerate(C):
        x = 16 + (i % 5) * 298; y = 322 + (i // 5) * 146; Rr(x, y, 284, 130, '#fff', L); dot(x + 24, y + 26, n); T(x + 46, y + 32, t, 18, 700, K, 'start')
        for k, s in enumerate(L_): T(x + 46, y + 62 + k * 26, s, 16, 400, G, 'start')
    x, y = 16 + 4 * 298, 322 + 146; Rr(x, y, 284, 130, '#f0f7fc', B, 1.6); T(x + 20, y + 32, '전 구간을 이어서 확인', 18, 700, B, 'start')
    for k, s in enumerate(('통신 진단: 막힌 구간 판정', '여러 지점 동시 캡처', '지점 사이 누락 패킷 비교')): T(x + 20, y + 62 + k * 26, s, 16, 400, K, 'start')
    T(16, 34, '실제 통신이 지나는 순서대로, 구간마다 확인할 수 있는 항목', 21, 700, K, 'start'); save('path', 1508, 616, pg)
    # ── 구조
    T(24, 38, '연결 구조', 21, 700, K, 'start'); Rr(40, 120, 200, 150, '#fff', L); o.append(f'<rect x="92" y="146" width="96" height="58" rx="3" fill="#fff" stroke="{K}" stroke-width="2.4"/><path d="M78,212 H202 L212,222 H68 Z" fill="{K}"/>'); T(140, 252, '작업자 단말(웹 브라우저)', 16, 600)
    Rr(420, 76, 360, 238, '#f0f7fc', B, 2.2); T(440, 108, 'Lynceus 어플라이언스', 19, 700, B, 'start')
    for k, (a, c) in enumerate((('웹 화면', '대시보드, 진단, 캡처, 분석'), ('접속 관리', '누를 때 연결, 끝나면 종료'), ('저장소', '인벤토리, 기록, 패킷, 계정(암호화)'))): Rr(440, 122 + k * 60, 320, 50, '#fff', L); T(454, 153 + k * 60, a, 16, 700, K, 'start'); T(536, 153 + k * 60, c, 15, 400, G, 'start')
    Ln(240, 195, 412, 195, G, 2.2, '', 'marker-end="url(#a)"'); T(326, 184, 'HTTPS 443', 16, 600, G)
    for k, (t, s, q) in enumerate((('NSX Manager', 'HTTPS 443', '인벤토리, 상태, 알람, Edge 명령 중계'), ('vCenter', 'HTTPS 443', '호스트와 VM 값, 이벤트'), ('Edge 노드', 'SSH 22', 'get 명령, 코어, 세션, 패킷 캡처'), ('ESX 호스트', 'SSH 22', 'esxtop, DFW, 패킷 캡처'))):
        yy = 92 + k * 70; Ln(780, yy, 978, yy, B, 2.2, '7 5', 'marker-end="url(#b)"'); T(878, yy - 8, s, 16, 600, B); mgr(1080, yy, t); T(1190, yy + 6, q, 16, 400, G, 'start')
    T(24, 378, '장비에 접속하는 시점', 21, 700, K, 'start')
    S = [('최초 연결', 'NSX, vCenter 등록 직후', '인벤토리 1회 수집', '종료 후 연결 차단', 1), ('평상시', '아무 화면도 실행하지 않음', '장비로 나가는 호출 0', '저장된 인벤토리만 표시', 0), ('Sync Inventory', '사용자가 버튼을 선택', '인벤토리 업데이트', '종료 후 연결 차단', 1), ('실시간, 진단, 캡처', '화면에서 시작을 선택', '필요한 장비에만 접속', '화면을 떠나면 차단', 1), ('평상시', '유휴 연결 자동 종료', '장비로 나가는 호출 0', '저장된 기록은 조회 가능', 0)]
    xs = [24, 318, 612, 906, 1200]
    for (t, a, c, d, on), x in zip(S, xs):
        w = 280 if x < 1200 else 270; Rr(x, 440, w, 148, '#f0f7fc' if on else '#fff', B if on else L, 1.8 if on else 1.4, '' if on else '6 5'); T(x + w/2, 472, t, 18, 700, B if on else G)
        for k, s in enumerate((a, c, d)): T(x + w/2, 506 + k * 28, s, 16, 600 if k == 1 else 400, K if k == 1 else G)
    Ln(24, 416, 1470, 416, G, 2, '', 'marker-end="url(#a)"')
    for (z, x) in zip(S, xs):
        if z[4]: o.append(f'<rect x="{x}" y="402" width="{280 if x<1200 else 270}" height="28" fill="{B}"/>'); T(x + 140, 421, '접속', 15, 700, '#fff')
        else: Rr(x, 402, 280 if x < 1200 else 270, 28, '#fff', L, 1.2, r=0); T(x + 135, 421, '접속 없음', 15, 400, G)
    save('arch', 1508, 612, pg); b.close()
