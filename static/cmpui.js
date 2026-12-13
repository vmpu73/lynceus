'use strict';
// State Compare: snapshot the device state and the NSX configuration, then compare two or more snapshots.
// app.js vCmp() calls LynceusCmp.view(). Uses the app helpers ($, api, table, badge, modal, devDlg, delKit, T, icon …).
// Progress is the real progress the server reports (/api/state/progress): devices read, views read, devices compared. No simulated percentage.
(()=>{
const SVGN='http://www.w3.org/2000/svg',SV=(t,a,...k)=>{const e=document.createElementNS(SVGN,t);for(const n in a||{})a[n]!=null&&e.setAttribute(n,a[n]);k.flat(3).forEach(c=>c!=null&&e.append(typeof c==='string'?document.createTextNode(c):c));return e};
// ── icons: one line icons for the menu and buttons (stroke, 24 grid, same weight as the other menu icons)
Object.assign(I,{
 cmp:'M2.5 6.5h8v11h-8zM13.5 6.5h8v11h-8zM6.5 10.5a1.5 1.5 0 1 0 0 3 1.5 1.5 0 0 0 0-3zM17.5 10.5a1.5 1.5 0 1 0 0 3 1.5 1.5 0 0 0 0-3zM9 3.5h6M13.5 2l1.5 1.5-1.5 1.5M15 20.5H9M10.5 19 9 20.5l1.5 1.5',
 cmpSnap:'M3 8h18v12H3zM8 8l1.5-3h5L16 8M12 10.5a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7zM18 10.5h.01',
 cmpDiff:'M2.5 6.5h8v11h-8zM13.5 6.5h8v11h-8zM9 3.5h6M13.5 2l1.5 1.5-1.5 1.5M15 20.5H9M10.5 19 9 20.5l1.5 1.5M5 10h3M5 13h3M16 10h3M16 13h2',
 cmpTool:'M14.5 5.5a4 4 0 0 0 4.9 5L11 19a2.1 2.1 0 0 1-3-3l8.5-8.4a4 4 0 0 1-2-2.1z',
 cmpRoute:'M4 18h7a3 3 0 0 0 3-3V9a3 3 0 0 1 3-3h3M17.5 3.5 20 6l-2.5 2.5M4 16v4'});
// feature mark (title): two snapshot cards in time, a shutter on the front one and a compare badge between them
function mark(sz=44){return SV('svg',{viewBox:'0 0 48 48',width:sz,height:sz,class:'cmp-mark','aria-hidden':'true'},
 SV('rect',{x:16,y:5,width:27,height:22,rx:3,class:'cmp-mk-b'}),SV('path',{d:'M21 10h8M21 14h12',class:'cmp-mk-l'}),
 SV('rect',{x:5,y:15,width:27,height:22,rx:3,class:'cmp-mk-f'}),SV('path',{d:'M11 15l2-4h9l2 4',class:'cmp-mk-fl'}),
 SV('circle',{cx:18.5,cy:26,r:6,class:'cmp-mk-fl'}),SV('path',{d:'M18.5 20v3.2M24.2 24.2l-3 1M22 31l-1.9-2.6M15 31l1.9-2.6M12.8 24.2l3 1',class:'cmp-mk-ap'}),
 SV('circle',{cx:36,cy:36,r:9,class:'cmp-mk-c'}),SV('path',{d:'M31.5 33.5h8.5m-2-2 2 2-2 2M40.5 38.5H32m2 2-2-2 2-2',class:'cmp-mk-a'}))}
// ── device and object glyphs: the same shapes as the flow diagram and the troubleshooting guide (static/guide.js, flow.js)
const GLY=()=>window.LynceusGlyph;
function kic(k,o={}){const g=GLY(),t=o.t||'',sz=o.sz||20;let vb='0 0 24 24',body=null;k=({redist:'gateway',bgp:'gateway',bgp_nbr:'gateway',tn_sw:'host',tep:'host',tnp:'host',uplink_prof:'host',vif:'segment'})[k]||k;
 if(g){if(k==='edge'){vb='-1 -1 23 18';body=g.edgeIc(0,0)}
  else if(k==='host'){vb='-1 -2 20 16';body=g.hostIc(0,0)}
  else if(k==='sr'||k==='gateway'){vb='0 0 24 24';body=g.router(12,12,10.5,'g-rnsx')}
  else if(k==='segment'){vb='0 0 30 20';body=g.sw(15,10,28,16)}
  else if(k==='gfw_rule'){vb='0 0 24 20';body=g.brick(2,2,20,16)}}
 if(!body&&(k==='lb'||k==='vs'||k==='pool')){vb='0 0 34 34';body=SV('g',{class:'fl-lb'},SV('circle',{cx:17,cy:17,r:15,class:'fl-lbc'}),SV('path',{d:'M8 17h6M14 17l10 -7M14 17h10M14 17l10 7',class:'fl-lba'}),SV('circle',{cx:14,cy:17,r:2.2,class:'fl-lbd'}))}
 if(!body&&k==='nat'){vb='0 0 36 30';body=SV('g',{class:'fl-nat'},SV('rect',{x:1,y:1,width:34,height:28,rx:4,class:'fl-natb'}),SV('path',{d:'M8 10h17m-4 -4l4 4l-4 4M28 20h-17m4 -4l-4 4l4 4',class:'fl-nata'}))}
 if(!body){const p=k==='mgr'?(I.bkmgr||'M4 4h16v5H4zM4 10.5h16v5H4zM4 17h16v3H4zM7 6.5h.01M7 13h.01'):k==='static_route'?I.cmpRoute:k==='host'?I.esx:I.obj;body=SV('path',{d:p,class:'cmp-kp'})}
 const s=SV('svg',{viewBox:vb,width:sz,height:sz,class:'cmp-k cmp-k-'+k,'aria-hidden':'true'},body);
 return t?$('span',{class:'cmp-kw'},s,$('small',{class:'cmp-kt'},t)):s}
// device kind from the inventory (name → node); old states have names only
const devNode=n=>tree&&[...(tree.edges||[]),...(tree.hosts||[])].find(z=>z.name===n);
const objNode=(dev,obj)=>{const d=devNode(dev);return d&&(d.children||[]).find(z=>z.name===obj)};
function devIc(name,kind){const x=devNode(name);return kic(kind||(x&&x.kind)||'edge')}
function objIc(dev,obj){if(!obj)return devIc(dev);const y=objNode(dev,obj),k=y?y.kind:/^SR-/.test(obj)?'sr':'lb';return kic(k,{t:k==='sr'?(y&&y.rtype||(/T0/.test(obj)?'T0':'T1')):''})}
const KN={edge:'Edge',host:'Host',mgr:'NSX Manager',sr:'Gateway',lb:'Load balancer'};
// ── CSS once
const CSS=`.cmp-mark .cmp-mk-b{fill:var(--soft);stroke:var(--mut);stroke-width:1.6}.cmp-mark .cmp-mk-l{stroke:var(--mut);stroke-width:1.6;stroke-linecap:round}
.cmp-mark .cmp-mk-f{fill:var(--card);stroke:var(--ac);stroke-width:2}.cmp-mark .cmp-mk-fl{fill:none;stroke:var(--ac);stroke-width:2;stroke-linejoin:round}.cmp-mark .cmp-mk-ap{stroke:var(--ac);stroke-width:1.4;stroke-linecap:round}
.cmp-mark .cmp-mk-c{fill:var(--ac);stroke:var(--card);stroke-width:2}.cmp-mark .cmp-mk-a{fill:none;stroke:var(--acf);stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.cmp-hero{display:flex;gap:16px;align-items:flex-start}.cmp-hero h2{margin:0 0 4px}.cmp-hero .lead{margin:0 0 4px}
.cmp-k{flex:none;vertical-align:middle;overflow:visible}.cmp-kp{fill:none;stroke:var(--g-mut);stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}.cmp-k .g-ic rect,.cmp-k .g-ic path{stroke-width:1.5}
.cmp-k-mgr .cmp-kp,.cmp-k-static_route .cmp-kp{stroke:var(--g-nsx)}
.cmp-kw{display:inline-flex;align-items:center;gap:3px;vertical-align:middle}.cmp-kt{font-size:10px;font-weight:600;color:var(--g-nsx);border:1px solid color-mix(in srgb,var(--g-nsx) 45%,transparent);border-radius:3px;padding:0 3px;line-height:14px}
.cmp-flow{display:grid;grid-template-columns:1fr 34px 1fr 34px 1fr;align-items:stretch;margin:16px 0 4px}
.cmp-fs{display:flex;gap:12px;align-items:center;padding:12px 14px;border:1px solid var(--line);border-radius:4px;background:var(--card);min-width:0;transition:border-color var(--tr),background var(--tr)}
.cmp-fs .cmp-fi{flex:none;width:40px;height:40px;border-radius:50%;display:grid;place-items:center;background:var(--soft);border:1px solid var(--line);position:relative}
.cmp-fs .cmp-fi svg{width:22px;height:22px}.cmp-fs .cmp-fn{position:absolute;top:-6px;left:-6px;width:18px;height:18px;border-radius:50%;background:var(--card);border:1px solid var(--line);font-size:11px;font-weight:600;display:grid;place-items:center}
.cmp-fs b{display:block;font-size:14px}.cmp-fs small{display:block;color:var(--mut);font-size:12px;margin-top:2px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.cmp-fs.on{border-color:var(--ac);background:color-mix(in srgb,var(--ac) 7%,var(--card));box-shadow:inset 0 -3px 0 var(--ac)}.cmp-fs.on .cmp-fi{background:var(--ac);border-color:var(--ac)}.cmp-fs.on .cmp-fi .i{color:var(--acf)}
.cmp-fs.done .cmp-fn{background:var(--okf,var(--ok));border-color:var(--okf,var(--ok));color:#fff}
.cmp-fa{display:grid;place-items:center;color:var(--mut)}.cmp-fa svg{width:26px;height:14px}
.cmp-what{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:10px;margin-top:10px}
.cmp-wc{border:1px solid var(--line);border-radius:4px;padding:10px 12px;background:var(--card)}.cmp-wc>div{display:flex;gap:8px;align-items:center;margin-bottom:6px}.cmp-wc p{margin:0;font-size:12.5px;color:var(--mut);line-height:1.45}
.cmp-sh{display:flex;align-items:center;gap:10px;margin:0 0 6px}.cmp-sh h2{margin:0}.cmp-sh .i{width:20px;height:20px;color:var(--ac)}
.cmp-sn{flex:none;width:24px;height:24px;border-radius:50%;display:grid;place-items:center;background:var(--soft);border:1px solid var(--line);font-size:12px;font-weight:600}
.cmp-dv{display:flex;flex-wrap:wrap;gap:6px;align-items:center}.cmp-dv .chip{padding-left:6px}.cmp-dv .chip .cmp-k{width:16px;height:16px}
button .i+span,.cmp-bt .i{margin-right:6px}.cmp-bt{display:inline-flex;align-items:center;gap:6px}.cmp-bt .i{width:16px;height:16px;margin:0}
.cmp-pg{margin-top:12px;border:1px solid var(--line);border-radius:4px;background:var(--soft);padding:10px 12px}
.cmp-pgh{display:flex;align-items:center;gap:10px;margin-bottom:8px;flex-wrap:wrap}.cmp-pgh b{font-size:13.5px}.cmp-pgh .grow{flex:1}
.cmp-bar{position:relative;height:6px;background:var(--line2);border-radius:3px;overflow:hidden;flex:1;min-width:60px}.cmp-bar i{position:absolute;left:0;top:0;bottom:0;background:var(--ac);border-radius:3px;transition:width .35s ease}
.cmp-bar.ok i{background:var(--ok)}.cmp-bar.bad i{background:var(--bad)}.cmp-bar.ind i{width:35%!important;animation:cmpind 1.2s ease-in-out infinite}
@keyframes cmpind{0%{left:-35%}100%{left:100%}}
.cmp-pr{display:grid;grid-template-columns:22px minmax(120px,220px) 100px 1fr 130px;gap:10px;align-items:center;padding:5px 0;border-top:1px solid var(--line2);font-size:13px}.cmp-pr:first-of-type{border-top:0}
.cmp-pr .nm{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;display:flex;gap:6px;align-items:center}.cmp-pr .ct{text-align:right;font-variant-numeric:tabular-nums;color:var(--mut)}
.cmp-st{display:inline-flex;align-items:center;gap:6px;font-size:12px;white-space:nowrap}.cmp-st.wait{color:var(--mut)}.cmp-st.run{color:var(--ac)}.cmp-st.ok{color:var(--ok)}.cmp-st.fail{color:var(--bad)}
.cmp-dot{width:12px;height:12px;border-radius:50%;border:1.5px dashed var(--mut);display:inline-block}
.cmp-spin{width:14px;height:14px;border-radius:50%;border:2px solid color-mix(in srgb,var(--ac) 25%,transparent);border-top-color:var(--ac);display:inline-block;animation:cmpspin .8s linear infinite}
@keyframes cmpspin{to{transform:rotate(360deg)}}
.cmp-ck{width:16px;height:16px;flex:none}.cmp-ck circle{fill:var(--ok)}.cmp-ck path{fill:none;stroke:#fff;stroke-width:2.2;stroke-linecap:round;stroke-linejoin:round;stroke-dasharray:14;stroke-dashoffset:0;animation:cmpck .35s ease-out}
.cmp-x circle{fill:var(--bad)}@keyframes cmpck{from{stroke-dashoffset:14}}
.cmp-w circle{fill:var(--warnl)}.cmp-w path{stroke-dasharray:none;animation:none}.cmp-bar.warn i{background:var(--warnl)}
.cmp-pr .cmp-why{grid-column:2/-1;margin-top:-3px;color:var(--mut);font-size:12px;overflow-wrap:anywhere}.cmp-pw{margin:8px 0 0;font-size:12.5px;color:var(--mut)}
.cmp-ur{border:1px solid var(--line);border-left:4px solid var(--mut);border-radius:4px;padding:10px 14px;margin:10px 0;background:var(--card)}.cmp-ur h3{margin:0 0 4px;font-size:14.5px;display:flex;gap:8px;align-items:center}
.cmp-tl{position:relative;overflow-x:auto;padding:6px 2px 4px;margin:6px 0 4px}
.cmp-tlr{display:flex;align-items:flex-start;min-width:min-content}
.cmp-tn{flex:none;width:150px;display:flex;flex-direction:column;align-items:center;cursor:pointer;border-radius:4px;padding:0 2px 6px;position:relative;background:none;border:0;color:inherit;text-align:center;font:inherit;min-height:0}
.cmp-tn:focus-visible{outline:2px solid var(--ac);outline-offset:1px}
.cmp-td{width:34px;height:34px;border-radius:50%;display:grid;place-items:center;background:var(--card);border:2px solid var(--line);position:relative;z-index:1;transition:border-color var(--tr),background var(--tr)}
.cmp-td .i{width:18px;height:18px;color:var(--mut)}.cmp-tn:hover .cmp-td{border-color:var(--ac)}
.cmp-tn.on .cmp-td{background:var(--ac);border-color:var(--ac)}.cmp-tn.on .cmp-td .i{color:var(--acf)}
.cmp-tl-l{position:absolute;top:-4px;right:-6px;min-width:18px;height:18px;border-radius:9px;background:var(--fg);color:var(--card);font-size:11px;font-weight:700;display:grid;place-items:center;padding:0 4px}
.cmp-tc{margin-top:6px;width:100%;border:1px solid var(--line);border-radius:4px;background:var(--card);padding:6px 8px;text-align:left;transition:border-color var(--tr),box-shadow var(--tr)}
.cmp-tn.on .cmp-tc{border-color:var(--ac);box-shadow:0 0 0 1px var(--ac)}
.cmp-tc b{display:block;font-size:12.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.cmp-tc small{display:block;font-size:11.5px;color:var(--mut);font-variant-numeric:tabular-nums}
.cmp-ti{display:flex;gap:4px;align-items:center;margin-top:4px;flex-wrap:wrap;font-size:11px;color:var(--mut)}.cmp-ti .cmp-k{width:15px;height:15px}
.cmp-cf{font-size:10.5px;padding:0 4px;border-radius:3px;border:1px solid var(--line);color:var(--mut);white-space:nowrap}
.cmp-tg{flex:1 0 46px;min-width:46px;height:34px;position:relative;display:grid;place-items:center}
.cmp-tg:before{content:'';position:absolute;left:-58px;right:-58px;top:16px;height:2px;background:var(--line);z-index:0}
.cmp-tg.in:before{background:var(--ac);height:4px;top:15px}
.cmp-tg>span{position:relative;z-index:1;font-size:11px;color:var(--mut);background:var(--card);padding:0 4px;border-radius:3px;white-space:nowrap;margin-top:-26px}
.cmp-tg>em{position:relative;z-index:1;font-style:normal;font-size:11px;font-weight:600;background:var(--card);border:1px solid var(--ac);color:var(--ac);border-radius:10px;padding:0 7px;white-space:nowrap;margin-top:24px}
.cmp-tg>em.z{border-color:var(--line);color:var(--mut)}
.cmp-new .cmp-tc,.cmp-newrow{animation:cmpnew 2.6s ease-out 1}
@keyframes cmpnew{0%,35%{background:color-mix(in srgb,var(--ok) 22%,var(--card));box-shadow:0 0 0 2px var(--ok)}100%{}}
.cmp-seg{display:flex;flex-wrap:wrap;gap:8px;margin:8px 0}.cmp-seg button{display:flex;flex-direction:column;align-items:flex-start;gap:2px;text-transform:none;letter-spacing:0;min-height:0;padding:8px 12px;border:1px solid var(--line);border-radius:4px;background:var(--card);color:var(--fg);font-weight:400}
.cmp-seg button.on{border-color:var(--ac);box-shadow:inset 0 -3px 0 var(--ac)}.cmp-seg b{font-size:13px}.cmp-seg small{font-size:12px;color:var(--mut)}
.cmp-cfg{display:grid;gap:10px;margin:8px 0 4px}
.cmp-cc{border:1px solid var(--line);border-left:4px solid var(--ac);border-radius:4px;background:var(--card);padding:10px 14px}
.cmp-cc.deleted{border-left-color:var(--s6)}.cmp-cc.modified{border-left-color:var(--warnl)}
.cmp-cch{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.cmp-cch .cmp-ttl{font-size:15px}.cmp-cch .cmp-ttl b{font-weight:600}.cmp-cch .gw{display:inline-flex;gap:5px;align-items:center;color:var(--mut);font-size:12.5px}.cmp-cch .who{color:var(--mut);font-size:12px;margin-left:auto}
.cmp-act{display:inline-flex;align-items:center;gap:4px;font-size:12px;font-weight:600;padding:1px 8px;border-radius:10px;border:1px solid}
.cmp-act.add{color:var(--inf);border-color:color-mix(in srgb,var(--inf) 45%,transparent);background:var(--infb)}.cmp-act.rem{color:var(--s6);border-color:color-mix(in srgb,var(--s6) 45%,transparent);background:color-mix(in srgb,var(--s6) 12%,var(--card))}
.cmp-act.chg{color:var(--warn);border-color:color-mix(in srgb,var(--warnl) 50%,transparent);background:var(--warnb)}.cmp-act.bad{color:var(--bad);border-color:color-mix(in srgb,var(--bad) 45%,transparent);background:var(--badb)}
.cmp-ff{display:flex;flex-wrap:wrap;gap:4px 14px;margin:6px 0 0;font-size:12.5px;color:var(--mut)}.cmp-ff b{color:var(--fg);font-weight:500}
.cmp-ef{margin-top:8px;padding-top:8px;border-top:1px dashed var(--line)}.cmp-ef>div:first-child{font-size:12.5px;color:var(--mut);display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin-bottom:4px}
.cmp-er{display:grid;grid-template-columns:minmax(150px,auto) 1fr auto;gap:12px;align-items:center;font-size:13px;padding:3px 0}.cmp-er code{font-size:12.5px}.cmp-er .mut{font-size:12px}
.cmp-er.side{opacity:.75}
.cmp-nc{border:1px solid var(--line);border-left:4px solid var(--warnl);border-radius:4px;padding:10px 14px;margin:10px 0;background:var(--card)}.cmp-nc.bad{border-left-color:var(--bad)}.cmp-nc.ok{border-left-color:var(--ok)}
.cmp-nc.unk{border-left-color:var(--mut)}
.cmp-vd2.unk{border-left-color:var(--mut)}
.cmp-nc h3{margin:0 0 4px;font-size:14.5px;display:flex;gap:8px;align-items:center}
.cmp-dg{width:760px;max-width:100%;height:auto;display:block;margin:6px 0 2px}.cmp-dg text{font-size:12px;fill:var(--fg)}.cmp-dg .m{fill:var(--mut);font-size:11px}
.cmp-dg .ln{fill:none;stroke:var(--line);stroke-width:1.5}.cmp-dg .nd{fill:var(--card);stroke:var(--line)}.cmp-dg .pl{stroke:none}
.cmp-lg{display:flex;gap:14px;flex-wrap:wrap;font-size:12px;color:var(--mut);margin:2px 0 6px}.cmp-lg span{display:inline-flex;gap:5px;align-items:center}
.cmp-p{display:inline-flex;align-items:center;justify-content:center;min-width:16px;height:16px;border-radius:8px;font-size:11px;font-weight:700;color:#fff;padding:0 4px}
.cmp-p.w{background:var(--bad)}.cmp-p.a{background:var(--inf)}.cmp-p.r{background:var(--s6)}.cmp-p.c{background:var(--mut)}
.vd .cmp-vl{flex-basis:100%;display:flex;flex-wrap:wrap;gap:6px 18px;margin-top:6px;font-size:14.5px}.vd .cmp-vl b{margin:0;font-size:14.5px}.vd .cmp-vl .cmp-actw{color:var(--ac)}.cmp-vd2{flex-wrap:wrap}
.cmp-dm{display:flex;flex-direction:column;gap:3px;margin-top:6px;font-size:12.5px}.cmp-dm:empty{display:none}.cmp-dm>span{display:flex;align-items:center;flex-wrap:wrap}.cmp-dm .cmp-ck{margin-right:5px}.cmp-dmo{color:var(--ok)}.cmp-dmn{color:var(--bad)}.cmp-dmi{color:var(--mut)}.cmp-dm b{color:var(--fg);font-weight:500}
.c1-dz,.card.dto .cmp-dv{outline:2px dashed var(--ac);outline-offset:4px}.cmp-flash .chip{animation:cmpnew 1.6s ease-out 1}
.cmp-all td{white-space:normal;vertical-align:top}
.cmp-all td code{white-space:nowrap}
.cmp-all .cmp-ab{flex-wrap:wrap}
.cmp-all td:last-child{min-width:150px}
.cmp-all td>span>span:has(>code){display:inline-flex;flex-wrap:wrap;gap:0 4px}
.cmp-src{display:inline-flex;gap:3px;margin-left:8px;padding:0 6px;border:1px solid var(--line);border-radius:3px;font-size:11px;color:var(--mut)}
.cmp-wc2{display:flex;flex-direction:column;gap:3px;align-items:flex-start}
.cmp-ab{display:inline-flex;gap:6px;align-items:center;white-space:nowrap}.cmp-ab .z{color:var(--mut)}
.cmp-mn{display:block;font-size:12px;color:var(--mut);white-space:normal;min-width:220px;max-width:340px}.cmp-mn b{color:var(--fg);font-weight:500}
@media (max-width:900px){.cmp-flow{grid-template-columns:1fr}.cmp-fa{transform:rotate(90deg);height:24px}.cmp-pr{grid-template-columns:22px 1fr 86px 70px}.cmp-pr .cmp-bar{display:none}.cmp-hero{flex-direction:column}}
@media (prefers-reduced-motion:reduce){.cmp-spin{animation:none;border-color:var(--ac);border-right-color:transparent}.cmp-bar i{transition:none}.cmp-bar.ind i{animation:none;width:100%!important;opacity:.45}
 .cmp-ck path{animation:none}.cmp-new .cmp-tc,.cmp-newrow{animation:none;box-shadow:0 0 0 2px var(--ok)}.cmp-fs,.cmp-td,.cmp-tc{transition:none}}`;
let css0=0;const css=()=>{if(css0)return;css0=1;document.head.append(Object.assign(document.createElement('style'),{textContent:CSS}))};
// ── small parts
const ib=(k,t,o)=>$('button',Object.assign({class:'cmp-bt'},o||{}),icon(k),$('span',t));
const ck=()=>SV('svg',{viewBox:'0 0 16 16',class:'cmp-ck','aria-hidden':'true'},SV('circle',{cx:8,cy:8,r:8}),SV('path',{d:'M4.5 8.3 7 10.7l4.6-5'}));
const xk=()=>SV('svg',{viewBox:'0 0 16 16',class:'cmp-ck cmp-x','aria-hidden':'true'},SV('circle',{cx:8,cy:8,r:8}),SV('path',{d:'M5.3 5.3l5.4 5.4M10.7 5.3l-5.4 5.4'}));
const wk=()=>SV('svg',{viewBox:'0 0 16 16',class:'cmp-ck cmp-w','aria-hidden':'true'},SV('circle',{cx:8,cy:8,r:8}),SV('path',{d:'M8 4v5M8 11.2v.6'}));
const ST={wait:['Waiting',()=>$('span',{class:'cmp-dot'})],run:['Reading',()=>$('span',{class:'cmp-spin'})],cmp:['Comparing',()=>$('span',{class:'cmp-spin'})],ok:['Done',ck],part:['Partly read',wk],fail:['Failed',xk]};
const stl=(s,cmp)=>{const k=s==='run'&&cmp?'cmp':s,[t,f]=ST[k]||ST.wait;return $('span',{class:'cmp-st '+s,role:'img','aria-label':T(t)},f(),$('span',t))};
const hm=t=>new Date(t*1e3).toLocaleString('sv-SE').slice(5,16),full=t=>new Date(t*1e3).toLocaleString('sv-SE');
const dur=s=>{s=Math.max(0,Math.round(s));return s<60?[String(s),' s']:s<3600?[String(Math.round(s/60)),' min']:s<172800?[String(Math.round(s/360)/10),' h']:[String(Math.round(s/8640)/10),' d']};
const durE=s=>{const[a,b]=dur(s);return $('span',$('span',a),$('span',b))};
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const jobId=()=>Math.random().toString(36).slice(2,12);
// progress panel bound to a server job. run() resolves with the request result; the panel keeps polling until it does
async function track(box,job,title,req,cmp,g){const t0=Date.now();let last=null,done=false,res,ex;
 const draw=()=>{if(!last)return;const D=last.devs||[],fd=z=>z.st==='ok'||z.st==='fail'||z.st==='part',tot=D.reduce((a,z)=>a+(z.of||1),0),got=D.reduce((a,z)=>a+(fd(z)?(z.of||1):Math.min(z.n||0,z.of||1)),0),pc=tot?Math.round(100*got/tot):0,fin=done&&!ex,ph=last.phase,pt=fin&&!cmp&&res&&res.part,nf=D.filter(z=>z.st==='fail'||z.st==='part').length;      // QA SCN-06: 읽지 못한 장비가 있으면 초록 성공이 아니다
  const hd=$('div',{class:'cmp-pgh'},pt?wk():fin?ck():ex?xk():$('span',{class:'cmp-spin'}),$('b',pt?'State saved, but part of it could not be read':fin?(cmp?'Comparison finished':'State saved'):ex?(cmp?'Comparison failed':'Saving failed'):title),
   $('span',{class:'mut'},ph==='write'&&!fin?'Writing the state file on this appliance':ph==='load'&&!fin?'Reading the two saved states':''),$('span',{class:'grow'}),
   $('span',{class:'mut'},$('span',String(D.filter(fd).length)),$('span',' / '),$('span',String(D.length)),$('span',cmp?' compared':' finished'),...(!cmp&&nf?[$('span',' · '),$('span',{class:'t-warn'},$('span',String(nf)),$('span',' not fully read'))]:[])),
   $('span',{class:'mut'},durE((Date.now()-t0)/1e3)));
  const bar=$('div',{class:'cmp-bar'+(pt?' warn':fin?' ok':ex?' bad':ph==='write'||ph==='load'?' ind':''),role:'progressbar','aria-valuemin':0,'aria-valuemax':100,'aria-valuenow':fin?100:pc,'aria-label':T(title)},$('i',{style:`width:${fin?100:pc}%`}));
  box.replaceChildren(hd,$('div',{style:'margin:0 0 8px'},bar),...D.map(z=>$('div',{class:'cmp-pr'},z.id==='cfg'?kic('mgr'):kic(z.kind||'edge'),$('span',{class:'nm',title:z.name},$('span',z.id==='cfg'?(cmp?'NSX configuration':'NSX configuration (Policy)'):z.name)),stl(z.st,cmp),
   cmp?$('span'):$('div',{class:'cmp-bar'+(z.st==='ok'?' ok':z.st==='fail'?' bad':z.st==='part'?' warn':'')},$('i',{style:`width:${fd(z)?100:Math.round(100*(z.n||0)/(z.of||1))}%`})),
   $('span',{class:'ct'},cmp?(z.st==='ok'?[$('span',String(z.n||0)),$('span',z.id==='cfg'?' config changes':' changes')]:''):[$('span',String(z.n||0)),$('span',' / '),$('span',String(z.of||0)),$('span',z.id==='cfg'?' steps':' items')]),
   !cmp&&z.why&&(z.st==='fail'||z.st==='part')?$('small',{class:'cmp-why'},$('span',z.st==='fail'?'Could not read':'Partly not read'),': ',$('span',z.why)):'')),
   pt?$('p',{class:'cmp-pw'},'Compare results for the devices above will show the parts that were not read as not compared, not as changes. To do: check the connection to those devices and save the state again.'):'',
   ex?err(ex):'')};
 box.hidden=false;box.replaceChildren($('div',{class:'cmp-pgh'},$('span',{class:'cmp-spin'}),$('b',title)));
 const p=req().then(r=>{res=r},e=>{ex=e}).finally(()=>{done=true});
 while(!done&&LG.has(g)){try{last=await api('/api/state/progress?job='+job)}catch{}draw();await Promise.race([p,sleep(700)])}
 try{last=await api('/api/state/progress?job='+job)}catch{}
 if(!LG.has(g))return;if(last&&last.phase==='unknown')last={devs:[]};draw();if(ex)throw ex;return res}
// ── classification of one change for the diagram and the chips
const cls=c=>c.what==='Added'?'a':c.what==='Removed'||c.what==='Not found now'?'r':c.sev==='bad'||c.sev==='warn'?'w':'c';
const CL={w:['Worse','!'],a:['Added','+'],r:['Removed','−'],c:['Changed','~']};
const pill=(k,n)=>$('span',{class:'cmp-p '+k,title:T(CL[k][0])},CL[k][1],n!=null?String(n):'');
// meaning of a forwarding or route row (server: cmpcfg.meaning)
const MN={bp:'SR-DR internal link (backplane)',lo:'Loopback',transit:'Tier-0 and Tier-1 transit link',seg_net:'Connected subnet of segment',seg_gw:'Gateway address on segment',static:'Static route',adv_static:'Advertised static route',adv_seg:'Advertised segment subnet',vip:'LB VIP of virtual server',tep:'Host TEP',vif:'VM network adapter',uplink:'Uplink profile',tn_sw:'Host switch'};
const sgn=n=>(n>0?'+':n<0?'−':'')+Math.abs(n);
function bgpE(m){const nm=(m.names||[]).length?[$('span',' · '),$('span','Config changes'),': ',$('b',m.names.join(', '))]:'';
 if(m.k==='bgp_adv')return $('span',{class:'cmp-mn'},$('span','Advertised by Tier-0'),' ',$('b',m.gw),$('span',' · '),$('span','expected'),' ',$('b',sgn(m.exp)),$('span',' · '),$('span','matches the change'),nm);
 if(m.k==='bgp_policy')return $('span',{class:'cmp-mn'},$('span','Tier-0 advertisement settings changed'),': ',$('b',m.gw),$('span',' · '),$('span','the number of routes is not calculated for this change'),nm);
 if(m.k==='bgp_gap')return $('span',{class:'cmp-mn t-warn'},$('span','Config changes explain'),' ',$('b',sgn(m.exp)),' ',$('span','of'),' ',$('b',sgn(m.obs)),$('span',' · '),$('span','the rest is not linked to a configuration change'),nm);
 return $('span',{class:'cmp-mn'},$('span','No configuration change on Tier-0'),' ',$('b',m.gw),' ',$('span','or its Tier-1 gateways explains this'),$('span',' · '),$('span','routes learned from other BGP peers are advertised too'))}
function meanE(c){const m=c.mean;if(!m)return null;if(/^bgp_/.test(m.k))return bgpE(m);return $('span',{class:'cmp-mn'},$('span',MN[m.k]||m.k),m.ip?[' ',$('code',m.ip)]:'',m.seg?[$('span',' · '),$('span','Segment'),' ',$('b',m.seg)]:'',m.approx?[$('span',' · '),$('span','matched by host')]:'',m.name?[' ',$('b',m.name)]:'',m.gw?[$('span',' · '),$('span','Gateway'),' ',$('b',m.gw)]:'',m.nh?[$('span',' · '),$('span','next hop'),' ',$('b',m.nh)]:'')}
const itemE=c=>{const p=String(c.item||'').replace(' (UTC)','');if(!c.mean||!/^(bp|lo|transit|seg_net|seg_gw|static|adv_static|adv_seg|vip)$/.test(c.mean.k))return $('span',p);const w=p.split(' '),pf=w[0],nh=c.mean.k==='static'&&w[1]&&/^[\d.:a-f]+$/i.test(w[1])?w[1]:'';return $('span',{title:p},$('code',pf),nh?[$('span',' → '),$('code',nh)]:'')};
const abE=c=>c.what==='Added'||c.what==='Removed'?$('span',{class:'cmp-ab'},$('span',{class:'z'},c.a),$('span','→'),$('b',c.b)):$('span',{class:'cmp-ab'},$('span',utcL(c.a)),$('span','→'),$('b',{class:c.sev==='bad'?'t-bad':c.sev==='warn'?'t-warn':''},utcL(c.b)));
const utcL=v=>{const m=/^(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)(\.\d+)?$/.exec(String(v||'').trim());if(!m)return typeof v==='string'?v.replace(/(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)(\.\d+)? UTC/g,(_,a,b)=>new Date(a+'T'+b+'Z').toLocaleString('sv-SE')):v;const d=new Date(m[1]+'T'+m[2]+'Z');return isNaN(d)?v:d.toLocaleString('sv-SE')};
// configuration change → one readable line: "Segment lynceus-cmp-test (198.18.250.1/24) connected"
const ACT={created:{segment:'connected',gateway:'created',vif:'connected',tep:'assigned'},deleted:{segment:'removed',vif:'disconnected'},modified:{}};
const actW0=z=>(ACT[z.act]||{})[z.type]||{created:'added',deleted:'removed',modified:'changed'}[z.act],actW=z=>{const w=actW0(z);return KO&&KO.x['[act] '+w]||w};      // own keys: 'removed' alone already means a removed file elsewhere
const actC=z=>({created:'add',deleted:'rem',modified:'chg'})[z.act];
function keyE(z){const v=z.v||{};if(z.type==='static_route')return[$('code',v.network||z.name),(v.next_hops||[]).length?[$('span',' → '),$('code',(v.next_hops||[]).map(h=>h.ip_address).join(', '))]:''];
 if(z.type==='segment')return[$('b',z.name),(v.subnets||[]).length?[' ',$('span',{class:'mut'},'(',(v.subnets||[]).map(s=>s.gateway_address).join(', '),')')]:''];
 if(z.type==='tep')return[$('b',z.name),v.ip?[' ',$('code',v.ip)]:''];if(z.type==='vif')return[$('b',z.name),v.segment?[' ',$('span',{class:'mut'},'(',$('span','Segment'),' ',v.segment,')')]:''];
 if(z.type==='redist')return[$('span',{class:'mut'},'Tier-0'),' ',$('b',z.gw)];if(z.type==='bgp_nbr')return[$('code',v.neighbor_address||z.name)];
 if(z.type==='nat')return[$('b',z.name),' ',$('span',{class:'mut'},'(',v.action||'',')')];if(z.type==='vs')return[$('b',z.name),v.ip_address?[' ',$('span',{class:'mut'},'(',v.ip_address,')')]:''];return[$('b',z.name)]}
const cfgShort=z=>[$('span',z.type_name),' ',$('b',z.type==='static_route'?(z.v||{}).network||z.name:z.name),' ',$('b',{class:'cmp-actw'},actW(z))];
const cfgLine=z=>[$('span',z.type_name),' ',keyE(z),' ',$('b',{class:'cmp-actw'},actW(z))];
// owner of a config object: gateway, host, or the hosts and clusters that use a shared profile
const HK=['tn_sw','tep','vif'],ownE=z=>z.gw?$('span',{class:'gw'},kic(HK.includes(z.type)?'host':'gateway',{sz:16}),$('span',z.gw)):(z.hosts||(z.v||{}).clusters||[]).length?$('span',{class:'gw'},kic('host',{sz:16}),$('span',(z.hosts||[]).length?(z.hosts||[]).join(', '):[T('Clusters')+' ',(z.v.clusters||[]).join(', ')])):'';
// who · when · where from: NSX audit log when found, otherwise the object's last-modified record
function whoE(z){const a=z.aud;if(a)return $('span',{class:'who'},$('span','by'),' ',$('b',a.who),a.src?[$('span',' · '),$('span','Source IP'),' ',$('code',a.src)]:'',$('span',' · '),$('span',full(a.at)),$('span',{class:'cmp-src',title:T('Operation')+': '+a.op+(a.ok?'':' (failed)')},$('span',T('Audit log')+': '+a.op)));
 if(!z.who&&!z.when)return HK.includes(z.type)?$('span',{class:'who'},$('span','Not in the NSX audit log (host state or vCenter change)')):'';return $('span',{class:'who'},z.who?[$('span','by'),' ',$('b',z.who)]:'',z.when?[' · ',$('span',full(z.when))]:'',$('span',{class:'cmp-src'},$('span','Last modified record')))}
// ── summary diagram: device → object → changed counts (worse · added · removed · changed)
function diagram(d,devKind){const by=new Map();for(const c of d.changes){const k=c.dev;by.has(k)||by.set(k,new Map());const m=by.get(k),o=c.obj||'';m.has(o)||m.set(o,{w:0,a:0,r:0,c:0,cat:new Set()});const z=m.get(o);z[cls(c)]++;z.cat.add(c.cat)}
 if(!by.size)return null;const RH=40,W=760,rows=[];by.forEach((m,dv)=>m.forEach((z,o)=>rows.push([dv,o,z])));const H=rows.length*RH+8,s=SV('svg',{viewBox:`0 0 ${W} ${H}`,class:'cmp-dg',role:'img','aria-label':T('Changes by device and object')});
 let y=4;by.forEach((m,dv)=>{const n=m.size,y0=y,yc=y0+n*RH/2;s.append(SV('rect',{x:2,y:yc-16,width:186,height:32,rx:4,class:'nd'}));const ic=devIc(dv,devKind[dv]);ic.setAttribute('x',10);ic.setAttribute('y',yc-10);ic.setAttribute('width',20);ic.setAttribute('height',20);s.append(ic,SV('text',{x:38,y:yc+4},dv.length>20?dv.slice(0,19)+'…':dv));
  m.forEach((z,o)=>{const ry=y+RH/2;s.append(SV('path',{d:`M188 ${yc}C226 ${yc} 226 ${ry} 262 ${ry}`,class:'ln'}),SV('rect',{x:262,y:ry-15,width:230,height:30,rx:4,class:'nd'}));
   const oi=o?objIc(dv,o):devIc(dv,devKind[dv]),oe=oi.tagName.toLowerCase()==='svg'?oi:oi.querySelector('svg');oe.setAttribute('x',270);oe.setAttribute('y',ry-9);oe.setAttribute('width',18);oe.setAttribute('height',18);s.append(oe);
   const lab=o||T('Device itself');s.append(SV('text',{x:294,y:ry-1},lab.length>26?lab.slice(0,25)+'…':lab),SV('text',{x:294,y:ry+11,class:'m'},[...z.cat].map(T).join(', ').slice(0,38)));
   let x=512;s.append(SV('path',{d:`M492 ${ry}H${x-4}`,class:'ln'}));for(const k of['w','a','r','c']){if(!z[k])continue;const w=34+String(z[k]).length*7,col={w:'var(--bad)',a:'var(--inf)',r:'var(--s6)',c:'var(--mut)'}[k];s.append(SV('rect',{x,y:ry-11,width:w,height:22,rx:11,class:'pl',style:`fill:${col}`}),SV('text',{x:x+10,y:ry+4,style:'fill:#fff;font-weight:700'},CL[k][1]+' '+z[k]));x+=w+6}
   y+=RH})});return s}
// ── the page
let sel=[];      // devices to save (kept while the appliance page is open)
async function view(){css();if(!sel.length)sel=fdev().filter(x=>!x.error&&(x.kind==='edge'||x.via==='ssh')).slice(0,40).map(x=>x.id);
 const g=gen,op=can('operator');let L=[],pick=[],res=null,newId='';
 const flow=$('div',{class:'cmp-flow',role:'list'}),nm=$('input',{placeholder:'e.g. Before patch','aria-label':'Name',style:'width:240px'}),dv=$('div',{class:'cmp-dv'}),pg1=$('div',{class:'cmp-pg',hidden:true,'aria-live':'polite'}),pg3=$('div',{class:'cmp-pg',hidden:true,'aria-live':'polite'}),
  tl=$('div',{class:'cmp-tl'}),lst=$('div'),hint=$('span',{class:'mut'}),out=$('div'),
  bs=ib('cmpSnap','Save current state',{class:'cmp-bt p',disabled:!op||!sel.length,onclick:()=>save()}),bc=ib('cmpDiff','Compare',{class:'cmp-bt p',disabled:true,onclick:()=>compare()});enterTo(bs,nm);
 const ok=x=>!x.error&&(x.kind==='edge'||x.via==='ssh'||!!x.node);      // a host without ESX root login is saved with its NSX configuration (host switch, uplink profile, TEP, VM adapters)
 const drawDev=()=>{const X=sel.map(i=>idx[i]).filter(Boolean);dv.replaceChildren($('button',{type:'button',class:'s',onclick:()=>devDlg({title:'Select devices',kinds:['edge','host'],sel:X.map(x=>x.id),max:40,ok,done:v=>{sel=v;drawDev()}})},'Select devices'),
  ...X.slice(0,8).map(x=>$('span',{class:'chip',title:kn(x)},kic(x.kind),$('span',x.name),$('button',{type:'button','aria-label':x.name+' remove',onclick:()=>{sel=sel.filter(i=>i!==x.id);drawDev()}},'×'))),X.length>8?$('span',{class:'mut'},'+'+(X.length-8)):X.length?'':$('span',{class:'mut'},'None selected'));bs.disabled=!op||!X.length};
 const fs=(n,ic,t,sub,cls_)=>$('div',{class:'cmp-fs '+cls_,role:'listitem'},$('span',{class:'cmp-fi'},icon(ic),$('span',{class:'cmp-fn'},String(n))),$('div',{style:'min-width:0'},$('b',t),$('small',...sub)));
 const arr=()=>$('span',{class:'cmp-fa','aria-hidden':'true'},SV('svg',{viewBox:'0 0 26 14'},SV('path',{d:'M1 7h22M18 2l5 5-5 5',fill:'none',stroke:'currentColor','stroke-width':1.6,'stroke-linecap':'round','stroke-linejoin':'round'})));
 const drawFlow=()=>{const cur=res?3:!L.length?1:L.length===1?2:3,last=L[0];
  flow.replaceChildren(fs(1,'cmpSnap','Save the state',L.length?[$('span',String(L.length)),$('span',' saved'),$('span',' · '),$('span','last'),' ',$('span',hm(last.t))]:['No saved states yet'],cur===1?'on':L.length?'done':''),arr(),
   fs(2,'cmpTool','Make the change',['Patch, fail over or reconfigure'],cur===2?'on':L.length>1?'done':''),arr(),
   fs(3,'cmpDiff','Compare',pick.length>1?[$('span',String(pick.length)),$('span',' selected')]:['Select two or more saved states'],cur===3?'on':''))};
 const WH=[['edge','Edge','HA state and failover, port link and errors, BFD state and flaps, TEP tunnels and MTU, Manager and Controller connections'],['sr','Gateway (Tier-0 · Tier-1 SR)','BGP state, session restarts and prefix counts (Tier-0), routes and next hops added or removed, forwarding table, MAC changes'],['lb','Load balancer','Virtual server state and VIP, pool state and members up, member health and flaps'],['host','Host','TEP tunnel state and flaps, NIC link, speed and MTU, VMkernel IP and MTU, routes, VDS settings, storage paths, DFW filters on vNICs, ESX version (read over SSH). A host without ESX root login is saved with its NSX configuration only: host switch, uplink profile, TEP and VM adapters'],['mgr','NSX configuration','Gateways on the selected Edges: connected segments, static routes, NAT rules, gateway firewall rules, LB virtual servers and pools, with who changed them and when']];
 const[side,sec]=split(),dm=$('div',{class:'cmp-dm',role:'status','aria-live':'polite'}),c1=$('div',{class:'card'});
 sec.append($('div',{class:'card'},$('div',{class:'cmp-hero'},mark(48),$('div',{class:'grow',style:'min-width:0'},$('h2','Compare the state before and after a change'),$('p',{class:'lead'},'Save a snapshot of Edges and hosts and of their NSX configuration before a change such as a patch, failover test or configuration change, save another one afterwards, and see what was changed and what became different on the devices.'),$('p',{class:'mut',style:'margin:0'},'Saving only reads from the devices and NSX Manager. Nothing is changed on them.'))),flow,
   $('details',{style:'margin-top:10px'},$('summary','What is saved'),$('div',{class:'cmp-what'},WH.map(([k,t,d])=>$('div',{class:'cmp-wc'},$('div',kic(k,{sz:22,t:k==='sr'?'T0 · T1':''}),$('b',t)),$('p',d)))))),
  (c1.append($('div',{class:'cmp-sh'},$('span',{class:'cmp-sn'},'1'),icon('cmpSnap'),$('h2','Save the state before the change')),$('p',{class:'mut',style:'margin:0 0 10px'},'Select the Edges and hosts that the change can affect, or drag them from the inventory tree onto this card, name the state and save it. The NSX configuration of the gateways on the selected Edges is saved with it.'),dv,dm,$('div',{style:'height:10px'}),$('div',{class:'row'},nm,bs),pg1),c1),
  $('div',{class:'card'},$('div',{class:'cmp-sh'},$('span',{class:'cmp-sn'},'2'),icon('cmpTool'),$('h2','Make the change on the devices')),$('p',{class:'mut',style:'margin:0'},'Patch, fail over or reconfigure as planned. You can leave this page; the saved state stays on the appliance.')),
  $('div',{class:'card'},$('div',{class:'cmp-sh'},$('span',{class:'cmp-sn'},'3'),icon('cmpDiff'),$('h2','Compare saved states')),$('p',{class:'mut',style:'margin:0 0 6px'},'Select two saved states on the timeline, or three or more to see the changes in each interval. Compare with now reads the same devices again and compares.'),tl,$('div',{class:'row',style:'margin-top:6px'},bc,hint),pg3,$('details',{style:'margin-top:12px'},$('summary','Saved states'),lst)),out);
 drawDev();
 // drag and drop from the inventory tree (dragO, the same way as the other pages): Edges and hosts are added, anything inside an Edge or host adds that device
 const own=z=>{for(let x=z;x;x=x.up)if(x.kind==='edge'||x.kind==='host')return x;return null};
 const pre=z=>{const i=String(z.id).search(/(mgr|edge|host):/);return i<0?'':String(z.id).slice(0,i)};
 const exp=z=>z.kind==='mgr'?(tree.edges||[]).filter(e=>pre(e)===pre(z)&&!e.error):[];      // NSX Manager → the Edges it manages (their gateways' NSX configuration is saved with them)
 const why=z=>{if(z.kind==='mgr')return exp(z).length?'':'This NSX Manager has no connected Edges';const x=own(z);if(!x)return z.kind==='vc'?'vCenter itself is not saved. Drag its hosts or clusters':'Only Edges and hosts, or objects inside them, can be added';
  if(x.error)return 'Connection failed';if(x.kind==='host'&&x.via!=='ssh'&&!x.node)return 'Nothing to save: not prepared for NSX and no ESX root login';return ''};
 const sorts=L=>{const ok_=[],no=[];L.forEach(z=>{const w=why(z);w?no.push([z,w]):z.kind==='mgr'?ok_.push(...exp(z)):ok_.push(own(z))});return[[...new Map(ok_.map(x=>[x.id,x])).values()],no]};
 const dmsg=(L,drop)=>{const[A,N]=sorts(L),M=[],nc=A.filter(x=>x.kind==='host'&&x.via!=='ssh'),mg=L.filter(z=>z.kind==='mgr'&&!why(z));if(A.length)M.push($('span',{class:'cmp-dmo'},ck(),$('span',drop?'Added':'Can be added'),$('span',': '),$('b',A.map(x=>x.name).join(', '))));
  if(mg.length)M.push($('span',{class:'cmp-dmi'},$('span','NSX Manager: the Edges it manages are added. The NSX configuration of their gateways is saved with them')));
  if(nc.length)M.push($('span',{class:'cmp-dmi'},$('span','NSX configuration only (host switch, uplink profile, TEP, VM adapters). NICs, VMkernel, TEP tunnels and storage paths need ESX root login'),$('span',': '),$('b',nc.slice(0,4).map(x=>x.name).join(', ')+(nc.length>4?' +'+(nc.length-4):''))));
  const g_=new Map();N.forEach(([z,w])=>{g_.has(w)||g_.set(w,[]);g_.get(w).push(z.name)});g_.forEach((n,w)=>M.push($('span',{class:'cmp-dmn'},xk(),$('span',drop?'Not added':'Cannot be added'),$('span',': '),$('b',n.slice(0,4).join(', ')+(n.length>4?' +'+(n.length-4):'')),$('span',' · '),$('span',w))));dm.replaceChildren(...M)};
 const addL=L=>{const[A]=sorts(L);let n=0;for(const x of A){if(sel.includes(x.id))continue;if(sel.length>=40)break;sel.push(x.id);n++}drawDev();dmsg(L,true);if(n)dv.classList.add('cmp-flash'),setTimeout(()=>dv.classList.remove('cmp-flash'),1600)};
 c1.ondragover=e=>{if(!dragO)return;e.preventDefault();e.dataTransfer.dropEffect=sorts(dragO)[0].length?'copy':'none';if(!c1.classList.contains('dto')){c1.classList.add('dto');dmsg(dragO,false)}};
 c1.ondragleave=e=>{c1.contains(e.relatedTarget)||(c1.classList.remove('dto'),dm.replaceChildren())};
 c1.ondrop=e=>{if(!dragO)return;e.preventDefault();c1.classList.remove('dto');const L=dragO;dragO=null;addL(L)};
 treeView(side,{multi:new Set(),addT:'Add to State Compare',onsel:()=>{},onadd:L=>addL(L)});
 const upd=()=>{bc.disabled=pick.length<2;hint.replaceChildren(...(L.length<2?[$('span',L.length?'One state is saved. Save another one after the change to compare.':'No saved states yet.')]:pick.length>1?[$('span',String(pick.length)),$('span',' selected'),...(pick.length>2?[$('span',' · '),$('span',String(pick.length-1)),$('span',' intervals')]:[])]:[$('span','Select two states on the timeline. Selected: '),$('span',String(pick.length))]));drawFlow()};
 const setPick=v=>{pick=[...new Set(v)].filter(i=>L.some(x=>x.id===i)).sort((a,b)=>L.find(x=>x.id===a).t-L.find(x=>x.id===b).t).slice(-6);drawTl();drawList();upd()};
 const kindsOf=x=>{const K=(x.kinds&&x.kinds.length?x.kinds:(x.devs||[]).map(n=>{const z=devNode(n);return z?z.kind:'edge'})),c={};K.forEach(k=>c[k]=(c[k]||0)+1);return c};
 function drawTl(){const A=[...L].sort((a,b)=>a.t-b.t),ps=pick.map(i=>A.findIndex(x=>x.id===i)).filter(i=>i>=0),lo=Math.min(...ps),hi=Math.max(...ps),R=$('div',{class:'cmp-tlr'});
  if(!A.length){tl.replaceChildren($('p',{class:'mut',style:'margin:4px 0'},'No saved states yet.'));return}
  A.forEach((x,i)=>{if(i){const p=A[i-1],inr=ps.length>1&&i>lo&&i<=hi,pr=res&&res.pairs.find(z=>z.b===x.id&&z.a===p.id);R.append($('div',{class:'cmp-tg'+(inr?' in':''),'aria-hidden':'true'},$('span',durE(x.t-p.t)),pr&&pr.d?$('em',{class:pr.d.total?'':'z'},$('span',String(pr.d.total)),$('span',' changes')):''))}
   const li=pick.indexOf(x.id),kc=kindsOf(x);
   R.append($('button',{type:'button',class:'cmp-tn'+(li>=0?' on':'')+(x.id===newId?' cmp-new':''),'aria-pressed':li>=0?'true':'false',title:`${x.name} · ${full(x.t)}`,onclick:()=>setPick(li>=0?pick.filter(z=>z!==x.id):[...pick,x.id])},
    $('span',{class:'cmp-td'},icon('cmpSnap'),li>=0?$('span',{class:'cmp-tl-l'},String.fromCharCode(65+li)):''),
    $('span',{class:'cmp-tc'},$('b',x.name),x.rd?$('small',{class:'t-warn',title:T('Part of this state could not be read when it was saved')},'Partly read'):'',$('small',hm(x.t)),$('span',{class:'cmp-ti'},Object.entries(kc).map(([k,n])=>$('span',{class:'cmp-kw',title:T(KN[k]||k)},kic(k),$('span',String(n)))),x.cfg!=null?$('span',{class:'cmp-cf',title:T('NSX configuration saved')},'NSX config'):''))))});
  tl.replaceChildren(R);requestAnimationFrame(()=>{tl.scrollLeft=tl.scrollWidth})}
 const vw=async x=>{const D=modal(x.name,load('Reading',1));D.classList.add('wide');try{const d=await api('/api/state/'+x.id);D.replaceChildren($('h2',d.name),$('p',{class:'mut'},$('span',full(d.t)),$('span',' · '),$('span',d.devs.join(', '))),$('div',{class:'scroll',style:'max-height:60vh;overflow:auto'},d.items.map(([k,v])=>$('details',$('summary',$('b',k),'  ',$('small',{class:'mut'},v.length.toLocaleString())),$('pre',{class:'df'},v.join('\n'))))),$('div',{class:'row',style:'margin-top:14px'},$('button',{onclick:()=>D.close()},'Close')))}catch(e){D.replaceChildren($('h2',x.name),err(e),$('button',{onclick:()=>D.close()},'Close'))}};
 function drawList(){const K=delKit({what:'Saved states',key:x=>x.id,name:x=>x.name||x.id,ok:()=>op,run:async Z=>{for(const x of Z)await api('/api/state',{delete:x.id})},after:()=>{out.replaceChildren();res=null;return list()}});
  lst.replaceChildren(op&&L.length?$('div',{class:'row tlb'},$('span',{class:'mut'},'Check states to delete them'),$('span',{class:'grow'}),K.bar):'',table(['Compare','Name','Time','Devices','Saved by','Items','NSX configuration','',...(op?['']:[])],L.map(x=>[$('input',{type:'checkbox',style:'min-height:0;width:auto','aria-label':T('Select')+' '+x.name,checked:pick.includes(x.id),onchange:e=>setPick(e.target.checked?[...pick,x.id]:pick.filter(i=>i!==x.id))}),
   $('span',{class:x.id===newId?'cmp-newrow':''},x.name,x.rd?$('small',{class:'t-warn',style:'display:block'},$('span','Partly read'),': ',$('span',x.rd.fail.map(z=>z.dev).join(', '))):''),full(x.t),$('span',{class:'cmp-dv'},(x.devs||[]).map((n,i)=>$('span',{class:'cmp-kw'},devIc(n,(x.kinds||[])[i]),$('span',n)))),x.who,x.n,x.cfg==null?$('span',{class:'mut'},'Not saved'):$('span',String(x.cfg)),
   $('span',{class:'row',style:'gap:6px;flex-wrap:nowrap'},op?$('button',{class:'s',title:'Reads the same devices now and shows what is different',onclick:e=>now(x,e.target)},'Compare with now'):null,$('button',{class:'s',onclick:()=>vw(x)},'View')),...(op?[K.btn(x)]:[])]),[5,6],{empty:'No saved states',page:20}))}
 async function list(){L=await api('/api/state');if(!LG.has(g))return;pick=pick.filter(i=>L.some(x=>x.id===i));drawTl();drawList();upd()}
 async function save(name,ids){const job=jobId();bs.disabled=true;let r;try{r=await track(pg1,job,'Saving the current state',()=>api('/api/state',{name:name!=null?name:nm.value.trim(),ids:ids||sel,job}),false,g);if(name==null)nm.value='';newId=r.id;await list();setTimeout(()=>{newId=''},3000)}finally{bs.disabled=!op||!sel.length}return r}
 async function now(x,bt){const ids=x.ids.length?x.ids:x.devs.map(n=>devNode(n)).filter(Boolean).map(z=>z.id);if(!ids.length)return toast('The devices in this state are no longer in the inventory');bt.disabled=true;
  try{pg1.scrollIntoView({block:'nearest'});const j=await save(x.name.replace(/^(After: )+/,'').replace(/ · after \d\d-\d\d \d\d:\d\d$/,'').slice(0,60)+' · after '+new Date().toLocaleString('sv-SE').slice(5,16),ids);if(j){pick=[x.id,j.id];setPick(pick);await compare()}}catch(e){toast(e.message)}bt.disabled=false}
 async function compare(){const ids=[...pick];if(ids.length<2)return;bc.disabled=true;out.replaceChildren();const pairs=ids.slice(1).map((b,i)=>({a:ids[i],b,d:null}));res={pairs,cur:0};
  try{for(let i=0;i<pairs.length;i++){const z=pairs[i],job=jobId(),A=L.find(x=>x.id===z.a),B=L.find(x=>x.id===z.b);z.d=await track(pg3,job,pairs.length>1?`${T('Comparing interval')} ${i+1} / ${pairs.length}: ${A.name} → ${B.name}`:'Comparing the two states',()=>api(`/api/state/diff?a=${z.a}&b=${z.b}&job=${job}`),true,g);if(!LG.has(g))return}
   res.cur=0;drawTl();drawFlow();show()}catch(e){res=null;drawFlow()}finally{bc.disabled=pick.length<2}}
 function show(){const P_=res.pairs,z=P_[res.cur],d=z.d;const kinds={};[z.a,z.b].forEach(i=>{const x=L.find(q=>q.id===i);x&&(x.devs||[]).forEach((n,j)=>{if(x.kinds&&x.kinds[j])kinds[n]=x.kinds[j]})});
  const segs=P_.length>1?$('div',{class:'cmp-seg',role:'tablist'},P_.map((p,i)=>{const A=L.find(x=>x.id===p.a),B=L.find(x=>x.id===p.b);return $('button',{type:'button',role:'tab','aria-selected':i===res.cur?'true':'false',class:i===res.cur?'on':'',onclick:()=>{res.cur=i;show()}},$('b',String.fromCharCode(65+i),' → ',String.fromCharCode(66+i)),$('small',A?A.name:'',' → ',B?B.name:''),$('small',$('span',String(p.d.total)),$('span',' changes'),$('span',' · '),$('span',String((p.d.cfg||[]).length)),$('span',' config changes'),$('span',' · '),$('span',String(p.d.nocfg||0)),$('span',' without a config change')))})):null;
  out.replaceChildren(segs||'',result(d,kinds));out.scrollIntoView({behavior:matchMedia('(prefers-reduced-motion: reduce)').matches?'auto':'smooth',block:'start'})}
 // 비교한 두 상태의 장비를 현황 점검 대상으로 채운다(실행은 사람이 Run check 로). 장비 호출 없음
 function toHc(){const z=res&&res.pairs[res.cur];if(!z)return;const ids=[z.a,z.b].flatMap(i=>{const x=L.find(q=>q.id===i);return x?(x.ids&&x.ids.length?x.ids:(x.devs||[]).map(n=>devNode(n)).filter(Boolean).map(q=>q.id)):[]});
  const p=LShare.hcPick(ids,idx);if(!p.ids.length)return toast(T('The devices in this state are no longer in the inventory'));
  hlSel=p.ids;hlScope='';hlAuto=0;go('health');const S_=p.skip,sk=S_.missing+S_.over+S_.other;      // WED-10: 빠진 수를 이유별로(한도 · 인벤토리에 없음 · 점검 대상이 아닌 종류)
  const why=[S_.over?`${T('Over the Health Check limit (20 Edges, 40 hosts)')}: ${S_.over}`:'',S_.missing?`${T('No longer in the inventory')}: ${S_.missing}`:'',S_.other?`${T('Not an Edge or a host')}: ${S_.other}`:''].filter(Boolean).join(' · ');
  setTimeout(()=>(sk?toast:toastOk)(`${T('Devices filled in')}: ${p.ids.length}${sk?` · ${T('Not added')}: ${sk} (${why})`:''}. ${T('Select Run check to start.')}`),300)}
 function result(d,kinds){const ts=t=>full(t),n=v=>d.changes.filter(c=>c.sev===v).length,b=n('bad'),w=n('warn'),i_=n('info'),tot=d.cats.reduce((a,c)=>a+c.n,0),SN={bad:'Critical',warn:'Warning',info:'Info',ok:'Same',unk:'Not compared'},C=d.cfg||[],CU=d.cfg_unk||[],PU=!!(d.cfg_part||CU.length||(d.cfg_err||[]).length),NC=d.changes.filter(c=>c.nocfg),ncb=NC.filter(c=>c.sev==='bad'||c.sev==='warn');
  let fs='',fc='';const box=$('div',{class:'cmp-all'});
  const dr=()=>{const R=d.changes.filter(c=>(!fs||(fs==='nocfg'?c.nocfg:c.sev===fs))&&(!fc||c.cat===fc));box.replaceChildren($('div',{class:'row',style:'margin:4px 0 10px'},$('div',{class:'seg big'},[['','All',d.changes.length],['bad','Critical',b],['warn','Warning',w],['info','Info',i_],...(d.cfg_known?[['nocfg','Without a config change',NC.length]]:[])].map(([k,t,c])=>$('button',{class:fs===k?'on':'',disabled:!!(k&&!c),onclick:()=>{fs=k;dr()}},t,$('small',String(c))))),fc?$('span',{class:'chip'},fc,$('button',{'aria-label':'Clear','onclick':()=>{fc='';dr()}},'×')):null),
   table(['Severity','Device','Object','Item','Meaning','What changed'],R.map(c=>[badge(c.sev,SN[c.sev]),$('span',{class:'cmp-kw'},devIc(c.dev,kinds[c.dev]),$('span',c.dev)),$('span',{class:'cmp-wc2'},c.obj?$('span',{class:'cmp-kw'},objIc(c.dev,c.obj),$('span',c.obj)):'',$('span',{class:'cmp-mn'},c.cat)),itemE(c),$('span',meanE(c)||'',c.cause!=null&&C[c.cause]?$('span',{class:'cmp-mn'},$('span','Cause'),': ',cfgShort(C[c.cause])):c.nocfg&&!(c.mean&&/^bgp_/.test(c.mean.k))?$('span',{class:'cmp-mn t-warn'},'No config change found'):c.why?$('span',{class:'cmp-mn'},c.why):''),$('span',{class:'cmp-wc2'},$('span',{class:'cmp-kw'},pill(cls(c)),$('b',c.what)),abE(c))]),[],{page:25,empty:'No changes'}))};
  const UR=d.unread||[],URn=d.unread_n||UR.length;      // QA SCN-07: 읽지 못한 보기는 변화(Worse)가 아니라 비교하지 못한 것 — 회색 · 이유 · 할 일
  const hv=ncb.some(c=>c.sev==='bad')||(!d.cfg_known&&b)?'bad':ncb.length||(!d.cfg_known&&w)?'warn':d.unk?'unk':'ok';
  const head=$('div',{class:'vd cmp-vd2 '+(hv==='ok'&&PU?'unk':hv)},
   $('b',C.length?(ncb.length?'Configuration changed, and some devices changed without a configuration change':PU?'Configuration changed; part of the NSX configuration could not be compared':'Configuration changed; device changes match it'):ncb.length||(!d.cfg_known&&(b||w))?(b?'Service-affecting changes found':'Changes to review'):PU?'Not confirmed: part of the NSX configuration could not be read':d.unk?(URn?[$('span','Not confirmed: '),$('span',String(URn)),$('span',' views could not be read')]:'Not confirmed: some items were not compared'):d.total?'Only informational changes':'No changes'),
   $('span',$('span',tot.toLocaleString()),$('span',' items compared'),$('span',' · '),$('span',String(C.length)),$('span',' config changes'),$('span',' · '),$('span',d.total.toLocaleString()),$('span',' device changes')),
   C.length?$('div',{class:'cmp-vl'},C.slice(0,4).map(z=>$('span',{class:'cmp-kw'},kic(z.type,{sz:16}),cfgShort(z))),C.length>4?$('span',{class:'mut'},'+'+(C.length-4)):''):'');
  // configuration changes with the device rows they explain
  const cfgCards=C.map((z,ix)=>{const G=(d.groups||[]).find(q=>q.cfg===ix),rows=G?G.rows.map(j=>d.changes[j]):[],by=new Map();rows.forEach(c=>{const k=(c.mean&&/^(bp|lo|transit|seg_net|seg_gw|static|adv_static|adv_seg|vip)$/.test(c.mean.k)?String(c.item).split(' ')[0]:String(c.item))+'|'+c.cat+'|'+c.what;by.has(k)||by.set(k,{c,devs:[]});by.get(k).devs.push(c.dev)});
   const main=[...by.values()].filter(q=>!q.c.side),side=[...by.values()].filter(q=>q.c.side);
   return $('div',{class:'cmp-cc '+z.act},$('div',{class:'cmp-cch'},kic(z.type,{sz:22}),$('span',{class:'cmp-act '+actC(z)},{add:'+',rem:'−',chg:'~'}[actC(z)],' ',z.act==='created'?'Created':z.act==='deleted'?'Deleted':'Changed'),$('span',{class:'cmp-ttl'},cfgLine(z)),ownE(z),whoE(z)),
    (z.fields||[]).length?$('div',{class:'cmp-ff'},z.fields.filter(f=>z.act!=='created'||!['Transport zone','Connected gateway','Enabled on secondary'].includes(f[0])).slice(0,8).map(([k,a,b_])=>$('span',$('span',k),': ',a?[$('span',a),' → ']:'',$('b',b_||'(none)')))):'',
    $('div',{class:'cmp-ef'},$('div',icon('cmpRoute'),$('span','Effect on the devices')),rows.length?'':$('span',{class:'mut'},'No device change was found for this configuration change in the saved views'),
     ...main.map(q=>$('div',{class:'cmp-er'},itemE(q.c),meanE(q.c)||$('span',q.c.cat),$('span',{class:'cmp-kw'},pill(cls(q.c)),$('span',q.c.cat),$('span',' · '),...q.devs.map((n,i)=>[i?', ':'',devIc(n,kinds[n]),$('span',n)])))),
     side.length?$('div',{class:'cmp-er side'},$('span',{class:'mut'},'Also'),$('span',$('span',String(side.length)),$('span',' internal SR-DR link (backplane) rows'),$('span',' · '),$('span','created when the first segment is connected')),$('span',{class:'cmp-kw'},pill(cls(side[0].c)),...[...new Set(side.flatMap(q=>q.devs))].map((n,i)=>[i?', ':'',devIc(n,kinds[n]),$('span',n)]))):''))});
  const noc=d.cfg_known?$('div',{class:'cmp-nc '+(ncb.some(c=>c.sev==='bad')?'bad':ncb.length?'':PU?'unk':'ok')},$('h3',ncb.length?xk():PU?icon('help'):ck(),$('span','Changed without a configuration change'),$('span',{class:'mut',style:'font-weight:400'},String(NC.length))),
   ncb.length?$('p',{class:'mut',style:'margin:0 0 6px'},'These device changes have no configuration change behind them in the two snapshots: a BGP neighbor, port, tunnel or pool member that went down, or routes learned from a peer. Check these first when judging the impact of the work.',PU?$('span',{style:'display:block'},'Part of the NSX configuration could not be read, so a configuration change behind some of these rows may not be shown.'):''):$('p',{class:'mut',style:'margin:0'},NC.length?'Only informational changes, such as routes learned from a peer or counters that went up.':PU?'Not confirmed: part of the NSX configuration could not be read.':'Every device change is explained by a configuration change.'),
   NC.length?$('div',{class:'cmp-all'},table(['Severity','Device','Object','Item','Meaning','What changed'],NC.sort((p,q)=>({bad:0,warn:1,info:2})[p.sev]-({bad:0,warn:1,info:2})[q.sev]).slice(0,200).map(c=>[badge(c.sev,SN[c.sev]),$('span',{class:'cmp-kw'},devIc(c.dev,kinds[c.dev]),$('span',c.dev)),$('span',{class:'cmp-wc2'},c.obj?$('span',{class:'cmp-kw'},objIc(c.dev,c.obj),$('span',c.obj)):'',$('span',{class:'cmp-mn'},c.cat)),itemE(c),meanE(c)||(c.why?$('span',{class:'cmp-mn'},c.why):''),$('span',{class:'cmp-wc2'},$('span',{class:'cmp-kw'},pill(cls(c)),$('b',c.what)),abE(c))]),[],{page:10,noexp:true})):''):
   $('div',{class:'cmp-nc unk'},$('h3',icon('help'),$('span','NSX configuration not compared')),      // 원인별로(QA SCN-07): 저장 때 읽지 못함 · 스냅숏 없음
    $('p',{class:'mut',style:'margin:0 0 4px'},'Only the device state is compared, so the cause of each change is not shown.'),
    ...[d.a,d.b].filter(z=>z.cs&&z.cs!=='ok').map(z=>$('p',{style:'margin:0 0 4px'},$('b',z.name),': ',z.cs==='err'?[$('span','the NSX configuration could not be read when this state was saved'),z.ce?[' (',$('span',z.ce),')']:'']:$('span','saved without an NSX configuration snapshot (saved by an earlier version, or no gateway or host configuration was selected)'))),
    $('p',{class:'mut',style:'margin:0'},'To do: when NSX Manager answers, save the states again and compare them.'));
  const urc=UR.length?$('div',{class:'cmp-ur',role:'status'},$('h3',icon('help'),$('span','Not compared: these views could not be read'),$('span',{class:'mut',style:'font-weight:400'},String(URn))),
   $('p',{class:'mut',style:'margin:0 0 6px'},'They are not counted as changes: nothing is known about them for this interval. To do: check the connection to these devices, save the state again and compare again.'),
   $('div',{class:'cmp-all'},table(['Result','Device','Object','Items','State not read','Reason'],UR.map(z=>[badge('unk',SN.unk),$('span',{class:'cmp-kw'},devIc(z.dev,kinds[z.dev]),$('span',z.dev)),z.obj||'',z.cat,z.side==='a'?d.a.name:d.b.name,$('small',{class:'mut'},z.why||'Could not be read')]),[],{page:10,noexp:true}))):'';
  const dg=diagram(d,kinds);if(d.changes.length)dr();
  return $('div',{class:'card'},$('div',{class:'row'},$('div',{class:'cmp-sh grow',style:'margin:0'},icon('cmpDiff'),$('h2','Comparison result')),window.LynceusAI?LynceusAI.explainBtn('cmp',()=>d):null,window.LShare?$('button',{class:'s cmp-hc',title:'Put the devices of these two states in the Health Check list. The check runs when you select Run check',onclick:()=>toHc()},'Check these devices in Health Check'):null,$('button',{class:'s',onclick:()=>{out.replaceChildren();res=null;drawTl();drawFlow()}},'Clear result')),
   $('p',{class:'row',style:'gap:10px'},$('span',$('b',d.a.name),' ',$('small',{class:'mut'},ts(d.a.t))),$('span','→'),$('span',$('b',d.b.name),' ',$('small',{class:'mut'},ts(d.b.t))),$('small',{class:'mut'},'(',durE(d.b.t-d.a.t),')')),head,urc,
   d.cfg_known?$('div',$('div',{class:'cmp-sh',style:'margin-top:14px'},kic('mgr',{sz:20}),$('h2',{style:'font-size:16px'},'Configuration changes'),$('span',{class:'mut'},String(C.length))),C.length?$('div',{class:'cmp-cfg'},cfgCards):$('p',{class:'mut',style:'margin:4px 0'},'No configuration change in the gateways on the saved Edges or on the saved hosts.'),
    C.length&&d.aud?$('p',{class:'mut',style:'margin:2px 0 6px;font-size:12.5px'},d.aud.err?[$('span','The NSX audit log could not be read, so who and when come from the last modified record of each object'),': ',$('span',d.aud.err)]:[$('span','Who, when and where from: NSX audit log'),' (',$('span',String(d.aud.n)),$('span',' write operations between the two states'),')']):'',
    (d.cfg_err||[]).length?$('p',{class:'t-warn',style:'margin:4px 0'},$('span','Part of the NSX configuration could not be read: '),$('span',d.cfg_err.join('; '))):'',
    CU.length?$('div',{class:'cmp-nc unk'},$('h3',icon('help'),$('span','Not compared: the NSX configuration list could not be read'),$('span',{class:'mut',style:'font-weight:400'},String(CU.length))),
     $('p',{class:'mut',style:'margin:0 0 6px'},'These objects are not reported as created, deleted or changed: the list that holds them could not be read in one of the states. To do: save the state again when NSX Manager answers, then compare again.'),
     $('div',{class:'cmp-all'},table(['Result','Object','Gateway or host','State not read','Reason'],CU.map(z=>[badge('unk',SN.unk),$('span',{class:'cmp-kw'},kic(z.type,{sz:16}),$('span',z.type_name),' ',$('b',z.name)),z.gw||'',z.side==='a'?d.a.name:z.side==='b'?d.b.name:$('span','Both'),$('small',{class:'mut'},z.why||'')]),[],{page:10,noexp:true}))):''):'',
   noc,dg?$('div',$('div',{class:'cmp-sh',style:'margin-top:14px'},$('h2',{style:'font-size:16px'},'Changes by device and object')),$('div',{class:'cmp-lg'},['w','a','r','c'].map(k=>$('span',pill(k),$('span',CL[k][0])))),dg):'',
   $('details',{style:'margin-top:10px'},$('summary','Compared items'),table(['Compared','Items','Changes','Result','Note'],d.cats.map(c=>[c.name,c.n,c.ch?$('button',{class:'l',onclick:()=>{fc=c.name;fs='';dr();box.scrollIntoView({block:'nearest'})}},String(c.ch)):0,c.unk&&!c.n?$('span',badge('unk',SN.unk),(c.why||[]).length?$('small',{class:'mut',style:'display:block'},c.why.join('. ')):null):$('span',badge(c.sev,SN[c.sev]),c.unk&&(c.why||[]).length?$('small',{class:'mut',style:'display:block'},'Partly not compared: '+c.why.join('. ')):null),c.note?$('small',{class:'mut'},c.note):'']),[1,2],{noexp:true,page:30}),
    $('p',{class:'mut'},'Uptime, counters that always grow, read times and dynamic ARP entries are not treated as changes. A session that restarted between the two states is reported even if it is up again. Device times are shown in the time zone of this browser.')),
   d.changes.length?$('div',$('div',{class:'cmp-sh',style:'margin-top:14px'},$('h2',{style:'font-size:16px'},'All device changes')),box):'')}
 await list()}
window.LynceusCmp={view,kic,mark};
})();
