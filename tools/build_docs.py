"""소개서 · 설치 구성 가이드 · 운영 활용 가이드(PDF, Word) · AI 어시스턴트 안내서 · 음성 입력 안내서(PDF, Word) · 점검표(Excel) 생성. 원고는 docs/*.md"""
import base64, html, os, re, sys
from PIL import Image
from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor
from playwright.sync_api import sync_playwright
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); V = open(R + '/VERSION').read().strip(); FF = open(R + '/docs/ff.md').read().strip(); OUT = R + '/dist/docs'; os.makedirs(OUT, exist_ok=True); D = '2026년 12월'
# 표지 고지: 제품 로그인 화면 · About(static/app.js DISC)과 같은 문장. 바꿀 때는 두 곳을 함께 바꾼다
DISC_KO = 'Lynceus는 Broadcom 기술 지원 엔지니어가 현장 진단을 돕기 위해 제공하는 도구입니다. Broadcom 정식 제품이 아니며, Broadcom 표준 지원 프로그램이나 서비스의 지원 대상이 아닙니다. 어떠한 보증도 없이 있는 그대로(AS IS) 제공됩니다.'
DISC_EN = 'Lynceus is a field diagnostic tool provided by Broadcom technical support engineers. It is not a Broadcom product and is not supported under any Broadcom standard support program or service. It is provided AS IS without warranty of any kind.'
def parse(f):
    _cur[0] = f
    L, o, i = open(R + '/docs/%s.md' % f).read().replace('@@FF@@', FF).replace('@@V@@', V).split('\n'), [], 0
    while i < len(L):
        l = L[i]
        if m := re.match(r'(#+) (.*)', l): o.append(('h', len(m[1]), m[2]))
        elif m := re.match(r'!\[(.*)\]\((.*)\)', l):
            if not os.path.isfile(R + '/docs/' + m[2]): sys.exit('그림 파일이 없습니다: docs/%s (%s.md %d행)' % (m[2], f, i + 1))
            o.append(('img', m[1], R + '/docs/' + m[2]))
        elif l.startswith('```'):
            j = i + 1
            while not L[j].startswith('```'): j += 1
            o.append(('code', L[i + 1:j])); i = j
        elif l.startswith('|'):
            t = []
            while i < len(L) and L[i].startswith('|'):
                c = [x.strip() for x in re.split(r'(?<!\\)\|', L[i].strip().strip('|').replace('||', '\0\0'))]; c = [x.replace('\0\0', '||').replace('\\|', '|') for x in c]      # \| = 칸 안의 | 글자
                if not all(set(x) <= set('-:') for x in c): t.append(c)
                i += 1
            o.append(('tab', t)); continue
        elif m := re.match(r'(\d+)\. (.*)', l): o.append(('n', m[1], m[2]))
        elif l.startswith('- '): o.append(('li', l[2:]))
        elif l.strip(): o.append(('p', l))
        i += 1
    return o
SUB = {'ai-assistant': 'NSX · vSphere 실시간 진단 어플라이언스의 내장 AI 어시스턴트(미리 보기)', 'voice-input': 'NSX · vSphere 실시간 진단 어플라이언스의 음성 입력'}
def head(o):
    """(제목, 부제, 본문 시작 위치). 원고 둘째 줄이 문단이면 부제, 아니면(바로 ## 1. …) 부제 없이 둘째 줄부터 본문"""
    if len(o) > 1 and o[1][0] == 'p': return o[0][2], o[1][1], 2
    return o[0][2], SUB.get(_cur[0], ''), 1
_cur = ['']
def inl(s): s = html.escape(s, False); s = re.sub(r'`([^`]+)`', r'<code>\1</code>', s); return re.sub(r'\*\*(.+?)\*\*', r'<b>\1</b>', s)
CSS = '''@page{size:A4;margin:17mm 16mm 18mm}*{box-sizing:border-box}body{font:10.5pt/1.65 Pretendard,"Malgun Gothic",sans-serif;color:#1b1d36;word-break:keep-all;margin:0}.cv{height:255mm;display:flex;flex-direction:column;break-after:page;padding-top:58mm}.cv i{display:block;width:26mm;height:2.2mm;background:#2f7a5c;margin-bottom:9mm}.cv h1{font-size:30pt;margin:0;color:#1b3a5c;line-height:1.3}.cv p{font-size:14pt;color:#56616b;margin:5mm 0 0}.cv aside{margin-top:auto;font-size:9pt;line-height:1.6;color:#46525e;border:1px solid #c5ccd3;background:#f5f7f9;padding:3mm 4mm}.cv aside b{color:#1b3a5c}.cv aside span{display:block;margin-top:1.5mm;color:#66717c}.cv div{margin-top:6mm;font-size:11pt;color:#56616b;border-top:1px solid #c5ccd3;padding-top:4mm}.toc{break-after:page}.toc h2{border:0}.toc a{display:flex;color:inherit;text-decoration:none;padding:.55mm 0;line-height:1.4}.toc a.s{padding-left:7mm;font-size:10pt;color:#46525e}.toc a.m{font-weight:700;margin-top:1mm}.toc a span{flex:1;border-bottom:1px dotted #b5bec7;margin:0 3mm 1.2mm}h2{font-size:17pt;color:#1b3a5c;border-bottom:2px solid #1b3a5c;margin:9mm 0 3mm;padding-bottom:1mm;break-after:avoid}h3{font-size:12.5pt;margin:6mm 0 1.5mm;break-after:avoid;color:#1b3a5c}p{margin:1.8mm 0;orphans:2}.n{padding-left:8mm;text-indent:-8mm}.n span{display:inline-block;width:8mm;text-indent:0;color:#2f7a5c;font-weight:700}.li{padding-left:5mm;text-indent:-5mm}.li span{display:inline-block;width:5mm;text-indent:0}.k{break-after:avoid}figure{margin:3mm 0 5mm;break-inside:avoid;text-align:center}img{max-width:100%;max-height:87mm;border:1px solid #c5ccd3}figcaption{font-size:9pt;color:#56616b;margin-top:1mm}table{border-collapse:collapse;width:100%;font-size:9.6pt;margin:3mm 0 5mm;line-height:1.5}tr{break-inside:avoid}thead{display:table-header-group}th{background:#eef1f4;color:#1b3a5c;text-align:left}td,th{border:1px solid #b9c2cb;padding:1.4mm 2.4mm;vertical-align:middle}td:first-child{min-width:26mm}table.c td:not(:first-child),table.c th:not(:first-child){text-align:center}code{font-family:Menlo,Consolas,monospace;font-size:.88em;background:#eef1f4;padding:0 3px;word-break:break-all}pre{background:#f5f5f5;border:1px solid #d5dbe1;padding:3mm;font:9pt/1.6 Menlo,Consolas,monospace;break-inside:avoid;white-space:pre-wrap}'''
def pdf(f, name, b):
    o = parse(f); t, sub, s0 = head(o); body, toc, fg, k = [], [], 0, 0
    for i, x in enumerate(o[s0:], s0):
        nx = o[i + 1] if i + 1 < len(o) else ('',); kp = ' k' if nx[0] in ('img', 'tab', 'code') or (nx[0] == 'n' and x[0] == 'n') else ''
        if x[0] == 'h': k += 1; toc.append((x[1], x[2], 'h%d' % k)); body.append('<h%d id="h%d">%s</h%d>' % (x[1], k, inl(x[2]), x[1]))
        elif x[0] == 'p': body.append('<p class="%s">%s</p>' % (kp, inl(x[1])))
        elif x[0] == 'n': body.append('<p class="n%s"><span>%s.</span>%s</p>' % (kp, x[1], inl(x[2])))
        elif x[0] == 'li': body.append('<p class="li"><span>•</span>%s</p>' % inl(x[1]))
        elif x[0] == 'code': body.append('<pre>%s</pre>' % html.escape('\n'.join(x[1])))
        elif x[0] == 'img': fg += 1; body.append('<figure><img src="data:image/png;base64,%s"><figcaption>그림 %d. %s</figcaption></figure>' % (base64.b64encode(open(x[2], 'rb').read()).decode(), fg, x[1]))
        else: body.append('<table class="%s"><thead><tr>%s</tr></thead>%s</table>' % ('c' if 'Tiny' in x[1][0] else '', ''.join('<th>%s</th>' % inl(c) for c in x[1][0]), ''.join('<tr>%s</tr>' % ''.join('<td>%s</td>' % inl(c) for c in r) for r in x[1][1:])))
    path = '%s/Lynceus-%s-%s.pdf' % (OUT, V, name); pg = b.new_page(); nums = {}
    for _ in (0, 1):
        T = '<div class="toc"><h2>목차</h2>%s</div>' % ''.join('<a class="%s" href="#%s">%s<span></span>%s</a>' % ('m' if l == 2 else 's', i, inl(h), nums.get(i, '')) for l, h, i in toc)
        pg.set_content('<meta charset=utf-8><title>%s</title><style>%s</style><div class="cv"><i></i><h1>%s</h1><p>%s</p><aside><b>고지</b> %s<br><span>%s</span></aside><div>버전 %s&nbsp;&nbsp;|&nbsp;&nbsp;%s</div></div>%s%s' % (t, CSS, t, sub, html.escape(DISC_KO), html.escape(DISC_EN), V, D, T, ''.join(body))); pg.wait_for_timeout(1500)
        pg.pdf(path=path, prefer_css_page_size=True, print_background=True, display_header_footer=True, header_template='<i></i>', footer_template='<div style="font-size:8pt;width:100%%;padding:0 16mm;display:flex;justify-content:space-between;color:#66717c;font-family:Pretendard"><span>%s</span><span><span class=pageNumber></span> / <span class=totalPages></span></span></div>' % t)
        import pymupdf; d = pymupdf.open(path); p0 = 2
        for l, h, i in toc:
            h2 = re.sub(r'\s', '', h)
            for n in range(p0 - 1, len(d)):
                if n >= 1 and h2 in re.sub(r'\s', '', d[n].get_text()) and not (d[n].get_text().strip().startswith('목차') or n < TOCP(d)): nums[i] = n + 1; p0 = n + 1; break
    pg.close(); print(path, len(d), '쪽', os.path.getsize(path) >> 10, 'KB', '목차 미확인', [h for l, h, i in toc if i not in nums])
def TOCP(d):
    n = 1
    while n < len(d) and len(re.findall(r'\n\d+\s*$', d[n].get_text(), re.M)) >= 0 and any(x['kind'] == 1 for x in d[n].get_links()): n += 1
    return n
def F(r, z=10.5, b=False, c=(0x1b, 0x1d, 0x36), m=False):
    r.font.size = Pt(z); r.font.bold = b; r.font.color.rgb = RGBColor(*c); n = 'Consolas' if m else 'Malgun Gothic'; r.font.name = n; rf = r._element.get_or_add_rPr().find(qn('w:rFonts')); rf.set(qn('w:eastAsia'), 'Malgun Gothic'); rf.set(qn('w:hAnsi'), n); rf.set(qn('w:ascii'), n)
def runs(p, s, z=10.5, c=(0x1b, 0x1d, 0x36), b=False):
    for q in re.split(r'(\*\*.+?\*\*|`[^`]+`)', s):
        if q.startswith('**'): F(p.add_run(q[2:-2]), z, True, c)
        elif q.startswith('`'): F(p.add_run(q[1:-1]), z - 1, False, c, True)
        elif q: F(p.add_run(q), z, b, c)
def fld(p, ins, txt, z=10):
    for k, v in (('begin', 0), ('i', ins), ('separate', 0), ('t', txt), ('end', 0)):
        r = p.add_run(); F(r, z)
        if k == 'i': e = OxmlElement('w:instrText'); e.set(qn('xml:space'), 'preserve'); e.text = v
        elif k == 't': e = OxmlElement('w:t'); e.text = v
        else: e = OxmlElement('w:fldChar'); e.set(qn('w:fldCharType'), k)
        r._r.append(e)
def word(f, name):
    o = parse(f); t, sub, s0 = head(o); d = Document(); s = d.sections[0]; s.page_width, s.page_height = Cm(21), Cm(29.7); s.left_margin = s.right_margin = Cm(1.8); s.top_margin = Cm(1.9); s.bottom_margin = Cm(1.9); W = 17.4; s.different_first_page_header_footer = True
    NV = (0x1b, 0x3a, 0x5c); GR = (0x56, 0x61, 0x6b)
    for k, z in ((1, 16), (2, 12.5)):
        st = d.styles['Heading %d' % k]; st.font.size = Pt(z); st.font.color.rgb = RGBColor(*NV); st.paragraph_format.space_before = Pt(20 if k == 1 else 13); st.paragraph_format.space_after = Pt(5)
    def P(st=None, a=0, b=4): p = d.add_paragraph(style=st); p.paragraph_format.space_before = Pt(a); p.paragraph_format.space_after = Pt(b); p.paragraph_format.line_spacing = 1.4; return p
    p = P(a=190, b=14); F(p.add_run(t), 28, True, NV); p = P(b=200); F(p.add_run(sub), 14, False, GR); p = P(b=3); F(p.add_run('고지 '), 9, True, NV); F(p.add_run(DISC_KO), 9, False, GR); p = P(b=40); F(p.add_run(DISC_EN), 8.5, False, GR); p = P(); F(p.add_run('버전 %s  |  %s' % (V, D)), 11, False, GR); p.add_run().add_break(WD_BREAK.PAGE)
    H = [(x[1], x[2], 'b%d' % i) for i, x in enumerate(o) if x[0] == 'h' and i]
    p = P(b=10); F(p.add_run('목차'), 16, True, NV)
    for l, h, i in H:
        p = P(b=1, a=2 if l == 2 else 0); p.paragraph_format.left_indent = Cm(0 if l == 2 else .7); p.paragraph_format.line_spacing = 1.15; a = OxmlElement('w:hyperlink'); a.set(qn('w:anchor'), i); p._p.append(a); r = p.add_run(h); F(r, 10.5 if l == 2 else 10, l == 2); a.append(r._r)
        ppr = p._p.get_or_add_pPr(); tabs = OxmlElement('w:tabs'); tb = OxmlElement('w:tab'); tb.set(qn('w:val'), 'right'); tb.set(qn('w:leader'), 'dot'); tb.set(qn('w:pos'), str(int(W * 567))); tabs.append(tb); ppr.append(tabs); r = p.add_run('\t'); F(r, 10); fld(p, 'PAGEREF %s \\h' % i, PG.get((name, h), ''))
    p.add_run().add_break(WD_BREAK.PAGE); fg = 0; bk = 0
    for i, x in enumerate(o[s0:], s0):
        nx = o[i + 1][0] if i + 1 < len(o) else ''; keep = nx in ('img', 'tab', 'code') or x[0] == 'n' and nx == 'n'
        if x[0] == 'h':
            p = d.add_paragraph(style='Heading %d' % (x[1] - 1)); F(p.add_run(x[2]), 16 if x[1] == 2 else 12.5, True, NV); bk += 1; e = OxmlElement('w:bookmarkStart'); e.set(qn('w:id'), str(bk)); e.set(qn('w:name'), 'b%d' % i); p._p.insert(1, e); z = OxmlElement('w:bookmarkEnd'); z.set(qn('w:id'), str(bk)); p._p.append(z)
        elif x[0] == 'p': p = P(); runs(p, x[1]); p.paragraph_format.keep_with_next = keep
        elif x[0] in ('n', 'li'): p = P(); p.paragraph_format.left_indent = Cm(.75); p.paragraph_format.first_line_indent = Cm(-.75); p.paragraph_format.tab_stops.add_tab_stop(Cm(.75)); F(p.add_run((x[1] + '.' if x[0] == 'n' else '•') + '\t'), 10.5, True, (0x2f, 0x7a, 0x5c)); runs(p, x[-1]); p.paragraph_format.keep_with_next = keep
        elif x[0] == 'code':
            for l in x[1]: p = P(b=0); F(p.add_run(l), 9, m=True); e = OxmlElement('w:shd'); e.set(qn('w:val'), 'clear'); e.set(qn('w:fill'), 'F2F4F6'); p._p.get_or_add_pPr().append(e)
            P(b=2)
        elif x[0] == 'img':
            fg += 1; w, h = Image.open(x[2]).size; cw = min(W, 8.9 * w / h); p = P(b=2); p.alignment = WD_ALIGN_PARAGRAPH.CENTER; p.paragraph_format.keep_with_next = True; p.add_run().add_picture(x[2], width=Cm(cw)); q = p._p.find('.//' + qn('wp:docPr')); q.set('descr', x[1])
            sp = p._p.find('.//' + qn('pic:spPr')); ln = OxmlElement('a:ln'); ln.set('w', '6350'); sf = OxmlElement('a:solidFill'); cl = OxmlElement('a:srgbClr'); cl.set('val', 'C5CCD3'); sf.append(cl); ln.append(sf); sp.append(ln); p = P(b=9); p.alignment = WD_ALIGN_PARAGRAPH.CENTER; F(p.add_run('그림 %d. %s' % (fg, x[1])), 9, False, GR)
        else:
            T = x[1]; n = len(T[0]); ce = 'Tiny' in T[0]; q = d.add_table(rows=len(T), cols=n); q.style = 'Table Grid'; q.autofit = False
            wid = [max(min(max(sum(1.9 if ord(ch) > 255 else 1 for ch in r[j]) for r in T), 52), 9) for j in range(n)]; wid = [W * a / sum(wid) for a in wid]
            for a, r in enumerate(T):
                trp = q.rows[a]._tr.get_or_add_trPr(); e = OxmlElement('w:cantSplit'); trp.append(e)
                if a == 0: e = OxmlElement('w:tblHeader'); trp.append(e)
                for j, v in enumerate(r):
                    c = q.cell(a, j); c.width = Cm(wid[j]); c.vertical_alignment = 1; p = c.paragraphs[0]; p.paragraph_format.space_before = p.paragraph_format.space_after = Pt(2.5); p.paragraph_format.line_spacing = 1.25; runs(p, v, 9.5, NV if a == 0 else (0x1b, 0x1d, 0x36), a == 0); p.alignment = WD_ALIGN_PARAGRAPH.CENTER if ce and j else WD_ALIGN_PARAGRAPH.LEFT; p.paragraph_format.keep_with_next = a < min(2, len(T) - 1)
                    if a == 0: e = OxmlElement('w:shd'); e.set(qn('w:val'), 'clear'); e.set(qn('w:fill'), 'EEF1F4'); c._tc.get_or_add_tcPr().append(e)
            for e in q._tbl.tblPr.findall(qn('w:tblBorders')): q._tbl.tblPr.remove(e)
            B = OxmlElement('w:tblBorders')
            for k in ('top', 'left', 'bottom', 'right', 'insideH', 'insideV'): e = OxmlElement('w:' + k); e.set(qn('w:val'), 'single'); e.set(qn('w:sz'), '4'); e.set(qn('w:color'), 'B9C2CB'); B.append(e)
            q._tbl.tblPr.append(B); P(b=4)
    fp = s.footer.paragraphs[0]; F(fp.add_run(t + '\t\t'), 8.5, False, GR); fld(fp, 'PAGE', '1', 8.5); d.core_properties.title = t; d.core_properties.author = ''; d.core_properties.comments = ''
    path = '%s/Lynceus-%s-%s.docx' % (OUT, V, name); d.save(path); print(path, os.path.getsize(path) >> 10, 'KB')
PG = {}
def xlsx():
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.worksheet.datavalidation import DataValidation
    wb = Workbook(); wb.remove(wb.active); sd = Side(style='thin', color='B9C2CB'); bd = Border(sd, sd, sd, sd)
    S = [('1.사전 준비', ['항목', '입력 값', '작성 기준', '준비 여부'], [26, 40, 58, 13], [
        ('반입 파일', '예: OVA, 문서, 점검표 / + AI 모델 팩 / + 음성 팩', '진단 기능은 OVA와 문서만. AI 모델 팩 · 음성 팩 · GPU 드라이버 팩은 사용할 때만 별도 반입(설치 · 구성 가이드 1-1절)'), ('VM 이름', '예: lynceus01', 'vCenter에 표시되는 이름'), ('크기', '예: Small', 'Tiny, Small, Medium, Large 중 선택(3.크기 시트)'), ('IP 주소/Prefix', '', '고정 IP. 예: 10.0.0.10/24'), ('Gateway', '', 'Management Network 게이트웨이'), ('DNS 서버', '', '쉼표로 여러 개 입력'), ('NTP 서버', '', '2개 권장'), ('호스트 이름', '', 'FQDN 사용 가능'), ('포트 그룹', '', 'NSX Manager, vCenter, Edge, ESX 관리 IP와 통신할 수 있는 네트워크'), ('데이터스토어', '', 'Thin Provision. Small 20 GB 이상'), ('NSX Manager 주소', '', '클러스터 VIP 권장'), ('NSX 계정', '', 'Auditor 이상. Traceflow도 Auditor로 실행(Policy 권한 표 Plan & Troubleshoot › Traceflow: Auditor = FA, Manager 모드 권한 표 Traceflow: EA · CPA = FA, NA · NO · SA · SO · LBA · LBO = Execute, Auditor = Read) (출처: TechDocs NSX 4.2 Role-Based Access Control 표)'), ('vCenter 주소', '', '여러 대이면 모두 기재'), ('vCenter 계정', '', 'Read-only 이상'), ('Edge CLI 계정', '', '선택. 없으면 NSX Manager를 거쳐 읽음'), ('Edge root, ESX root', '', '선택. 캡처와 esxtop을 사용할 때 필요'),
        ('방화벽 TCP 443', '작업자 단말에서 Lynceus', '웹 화면'), ('방화벽 TCP 443', 'Lynceus에서 NSX Manager, vCenter', 'API'), ('방화벽 TCP 22', 'Lynceus에서 Edge, ESX 관리 IP', 'SSH'), ('방화벽 53, UDP 123', 'Lynceus에서 DNS, NTP', '이름 확인, 시각 동기화'), ('방화벽 TCP 636 또는 389', 'Lynceus에서 LDAP · Active Directory 서버', '외부 인증을 사용할 때만. LDAPS는 636, StartTLS는 389. 등록한 모든 서버(설치 · 구성 가이드 5-2절)'), ('방화벽 TCP 5480', 'Lynceus에서 vCenter', 'vCenter 지원 번들을 수집할 때만'), ('보안 검토와 승인', '', 'Broadcom 정식 제품이 아니며 Broadcom 표준 지원 대상이 아니고 보증 없이 있는 그대로(AS IS) 제공되므로, 고객사 보안 검토와 사용 승인을 받음(맨 위 고지)')]),
      ('2.설치 점검', ['점검 항목', '확인 방법', '정상 결과', '결과'], [30, 56, 48, 13], [
        ('반입 파일 무결성', 'Windows: certutil -hashfile <파일> SHA256, Linux: sha256sum <파일>', '.sha256 파일, model.json, 안내서의 값과 같음(설치 · 구성 가이드 1-1절)'), ('배포 완료', 'vSphere Client › Recent Tasks', 'Deploy OVF template이 Completed'), ('웹 접속', 'https://<Lynceus IP>/', '로그인 화면 표시'), ('버전', '로그인 후 왼쪽 아래', V), ('NSX 연결', 'Administration › Integrations › Accounts', 'Connected'), ('vCenter 연결', 'Administration › Integrations › Accounts', 'Connected'), ('vCenter와 NSX 연결 관계', 'Administration › Integrations › Accounts', 'vCenter 줄의 Linked NSX에 연결된 NSX 이름 표시'), ('Edge 접속', 'Administration › Integrations › Collection status', 'Direct CLI, Capture Available'), ('호스트 접속', 'Administration › Integrations › Collection status', 'NSX에 준비된 호스트는 SSH, Capture Available'), ('인벤토리 수', 'Administration › Sync Inventory', 'Edge, 호스트, VM, T1, 세그먼트, 가상 서버 수가 실제와 같음'), ('현황 점검', 'Diagnose › Health Check › Run check', '모든 장비의 결과가 표시되고 Not checked 없음'), ('통신 진단', 'Diagnose › Connectivity Diagnosis › Path diagnosis › Show examples', '경로와 구간별 확인 결과 표시'), ('패킷 캡처', '진단 결과 › Prepare capture at these points', '지점별 패킷 수와 경로 비교 표시'), ('Edge 코어', 'Live & Collect › Edge Cores › View live', 'DPDK 코어와 Service 코어 그래프 표시'), ('ESX 실시간', 'Live & Collect › ESX Live › View live', 'CPU, 메모리, 네트워크 값 표시'), ('수집 저장', 'Live & Collect › Timed Collection', '1분 수집 결과가 Collected Data › All Results에 표시'), ('연결 자동 종료', '사용을 마치고 60초 뒤 Home › Running Tasks', 'Activities running 0, Verify clean state 결과 Verified clean(남은 세션은 Close unused now로 바로 종료)'), ('배포 암호 변경', '웹 admin, ntsadmin, VM 콘솔 root', '세 암호 모두 변경(root는 VM 콘솔에서 변경, SSH root 로그인은 꺼진 상태 유지)'), ('사용자 등록', 'Administration › Users', '작업자별 계정과 권한 등록')]),
      ('3.크기', None, [24, 16, 16, 16, 16, 30, 30], None),     # docs/ff.md 자원표 열(크기 · 월드 1~3개 · 근거 월드 1~3개)
      ('4.운영 점검', ['주기', '점검 항목', '확인 위치', '결과'], [18, 54, 42, 13], [
        ('사용할 때마다', '구성이 바뀌었으면 인벤토리 동기화', '위쪽 Sync'), ('사용할 때마다', '작업 후 Stop all activity로 모든 작업 중지, Verify clean state로 장비에 남은 것이 없는지 확인', 'Home › Running Tasks'), ('사용할 때마다', 'ESX SSH, Edge root SSH 비활성화', 'vSphere Client, Edge CLI'), ('사용할 때마다', '필요한 pcap 다운로드', 'Tools › Packet Capture'), ('월 1회', '저장 용량과 불필요한 결과 삭제', 'Administration › Storage & Retention, Collected Data › All Results'), ('월 1회', '사용하지 않는 사용자 중지', 'Administration › Users'), ('월 1회', '실행 이력 검토', 'Administration › Audit Log'), ('월 1회', 'Terminal 세션 기록 검토, 쓰지 않으면 Terminal을 Off로 유지', 'Tools › Terminal, Administration › Settings'), ('구성 변경 시', 'Form factor 한도 초과 여부', 'Administration › Sync Inventory'), ('구성 변경 시', '변경된 장비 암호 반영', 'Administration › Integrations › Credentials'), ('구성 변경 시', 'NSX나 vCenter 추가 · 교체 후 연결 관계 확인', 'Administration › Integrations › Accounts의 Linked NSX, Linked vCenters'), ('사용 종료 시', 'VM 삭제와 등록했던 계정의 암호 변경', 'vCenter, NSX, Edge, ESX')])]
    for n, h, w, rows in S:
        ws = wb.create_sheet(n); ws.sheet_view.showGridLines = False
        if rows is None: T = [[c.strip() for c in l.strip('|').split('|')] for l in FF.split('\n') if '---' not in l]; h, rows = T[0], T[1:]
        else: rows = [list(r) + ['미완료' if n[0] == '1' else '미점검'] for r in rows]
        ws['A1'] = 'Lynceus ' + n.split('.')[1]; ws['A1'].font = Font('맑은 고딕', size=16, bold=True, color='1B3A5C'); ws.row_dimensions[1].height = 34
        ws['A2'] = '고지: ' + DISC_KO; ws['A2'].font = Font('맑은 고딕', size=9, color='56616B'); ws['A2'].alignment = Alignment('left', 'center', wrap_text=True); ws.merge_cells(start_row=2, start_column=1, end_row=2, end_column=len(w))
        dl = -(-int(sum(2 if ord(ch) > 0x2E80 else 1.1 for ch in ws['A2'].value)) // max(1, int(sum(w) * 0.95) - 2))      # 합친 칸 폭 기준 줄 수(9pt, 한글 2칸)
        ws.row_dimensions[2].height = max(30, 13 * dl + 8)
        for j, c in enumerate(h, 1): x = ws.cell(3, j, c); x.font = Font('맑은 고딕', size=11, bold=True, color='FFFFFF'); x.fill = PatternFill('solid', fgColor='005C8A'); x.alignment = Alignment('center', 'center', wrap_text=True); x.border = bd; ws.column_dimensions[chr(64 + j)].width = w[j - 1]
        def tw(v): return sum(2 if ord(ch) > 0x2E80 else 1.1 for ch in str(v))      # 칸 폭 단위로 어림한 글자 폭(한글은 2)
        ws.row_dimensions[3].height = max(28, 16 * max(-(-int(tw(c) * 1.1) // max(1, int(w[j] - 3))) for j, c in enumerate(h)) + 10)      # 머리글도 칸 폭에 맞춰 줄바꿈(11pt 굵게라 1.1배)
        for i, r in enumerate(rows, 4):
            ln = max(1, *[-(-int(tw(v)) // max(1, int(w[j] - 3))) for j, v in enumerate(r) if j < len(w) and v is not None])
            ws.row_dimensions[i].height = max(27, 15 * ln + 10)
            for j, v in enumerate(r, 1): x = ws.cell(i, j, v); x.font = Font('맑은 고딕', size=10.5); x.border = bd; x.alignment = Alignment('center' if j == len(h) or n[0] == '3' and j > 1 else 'left', 'center', wrap_text=True, indent=0 if j == len(h) else 1)
        if n[0] == '3':
            for k, t in enumerate(('NSX Manager 수는 NSX Instance 기준. Manager 3대 클러스터는 VIP 주소 하나로 등록하며 1대로 센다.', '호스트, VM, Edge, Tier-1 게이트웨이, 세그먼트, 가상 서버 한도는 등록한 모든 NSX의 합계, vCenter 한도는 등록한 전체 vCenter 수.', '한도를 넘으면 알림이 표시되고, 한도의 1.5배를 넘으면 동기화하지 않는다.')):
                c = ws.cell(5 + len(rows) + k, 1, '※ ' + t); c.font = Font('맑은 고딕', size=10.5, color='56616B'); c.alignment = Alignment('left', 'center', wrap_text=True, indent=1); ws.merge_cells(start_row=5 + len(rows) + k, start_column=1, end_row=5 + len(rows) + k, end_column=len(h)); ws.row_dimensions[5 + len(rows) + k].height = max(22, 15 * -(-int(tw(c.value)) // max(1, int(sum(w) - 4))) + 8)
        if n[0] != '3': dv = DataValidation('list', formula1='"미완료,완료,해당 없음"' if n[0] == '1' else '"미점검,정상,이상,해당 없음"'); ws.add_data_validation(dv); dv.add('D4:D%d' % (3 + len(rows)))
        ws.freeze_panes = 'A4'; ws.page_setup.orientation = 'landscape'; ws.page_setup.paperSize = 9; ws.page_setup.fitToWidth = 1; ws.page_setup.fitToHeight = 0; ws.sheet_properties.pageSetUpPr.fitToPage = True; ws.print_title_rows = '3:3'
    wb.properties.creator = ''; p = '%s/Lynceus-%s-점검표.xlsx' % (OUT, V); wb.save(p); print(p)
with sync_playwright() as pw:
    b = pw.chromium.launch(); pdf('소개서', '소개서', b); pdf('설치구성가이드', '설치구성가이드', b); pdf('운영활용가이드', '운영활용가이드', b)
    pdf('ai-assistant', 'AI어시스턴트안내서', b); pdf('voice-input', '음성입력안내서', b); b.close()
xlsx()
import subprocess, tempfile, pymupdf
for f, nm in (('설치구성가이드', '설치구성가이드'), ('운영활용가이드', '운영활용가이드'), ('ai-assistant', 'AI어시스턴트안내서'), ('voice-input', '음성입력안내서')):      # 쪽 번호를 채우려고 두 번 만든다. 고객 반입 문서는 PDF · Word 둘 다
    word(f, nm); t = tempfile.mkdtemp(); subprocess.run(['soffice', '--headless', '--convert-to', 'pdf', '--outdir', t, '%s/Lynceus-%s-%s.docx' % (OUT, V, nm)], capture_output=True, timeout=200); d = pymupdf.open(t + '/Lynceus-%s-%s.pdf' % (V, nm)); X = [re.sub(r'\s', '', g.get_text()) for g in d]; H = [x for x in parse(f) if x[0] == 'h'][1:]; st = next(i for i in range(2, len(X)) if re.sub(r'\s', '', H[0][2]) in X[i] and '....' not in X[i] and i > 1)
    n = st
    for x in H:
        while n < len(X) and re.sub(r'\s', '', x[2]) not in X[n]: n += 1
        PG[(f, x[2])] = str(n + 1) if n < len(X) else '?'
    print(f, 'Word', len(d), '쪽, 본문 시작', st + 1, [k for k, v in PG.items() if v == '?']); word(f, nm)
