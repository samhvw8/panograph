//! Self-contained `~42 KB` zero-dependency offline `.html` generator (`pano-viz::html`).
//!
//! Opens directly from `file://` with zero external network requests.
//! Embeds the exact pre-rendered SVG, the serialized [`VizGraph`] JSON payload, WCAG AA
//! Paper/Ink light+dark CSS, and a vanilla ES2020 pan/zoom/focus-cone/drawer/search/copy controller.

use crate::ir::{ThemeMode, VizGraph};
use crate::layout::layout_graph;
use crate::svg::{render_laid_out_svg, xml_escape};

const INLINE_CSS: &str = r#":root{--bg:#F7F6F2;--el:#EFECE4;--sel:#E5E1D6;--hot:#F5E2E5;--fg:#16150F;--fg2:#4A483F;--mut:#615E54;--rule:#7D796D;--acc:#8A1F31}
[data-theme="dark"]{--bg:#141310;--el:#1C1A15;--sel:#27241D;--hot:#351E22;--fg:#F3F1EA;--fg2:#C6C2B5;--mut:#9A9689;--rule:#757166;--acc:#E899A5}
*{box-sizing:border-box}html,body{margin:0;height:100%;background:var(--bg);color:var(--fg);font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow:hidden}
.bar{height:40px;display:flex;align-items:center;gap:8px;padding:0 12px;background:var(--el);border-bottom:1px solid var(--rule)}
.bar strong{font-size:12px;letter-spacing:.3px}.bar .sp{flex:1}
.bar input{background:var(--bg);color:var(--fg);border:1px solid var(--rule);border-radius:4px;padding:4px 8px;width:200px;font:inherit}
.bar button{background:var(--bg);color:var(--fg);border:1px solid var(--rule);border-radius:4px;padding:4px 8px;cursor:pointer;font:inherit}
.bar button:hover,.bar button.on{background:var(--sel);border-color:var(--acc);color:var(--acc)}
.main{display:flex;height:calc(100% - 40px);position:relative}
.stage{flex:1;overflow:hidden;cursor:grab;position:relative;user-select:none}.stage:active{cursor:grabbing}
.stage svg{transform-origin:0 0;display:block}
.stage .viz-card,.stage .viz-pill,.stage .viz-pkg{cursor:pointer}
.drawer{width:340px;max-width:45vw;background:var(--el);border-left:1px solid var(--rule);padding:12px;overflow:auto;display:none}
.drawer.open{display:block}.drawer h3{margin:0 0 6px;font-size:13px;color:var(--fg)}.drawer .meta{color:var(--mut);font-size:11px;margin-bottom:10px}
.drawer .row{padding:6px 8px;margin-bottom:6px;background:var(--bg);border:1px solid var(--rule);border-radius:5px}
.drawer .row b{color:var(--fg)}.drawer .row small{display:block;color:var(--fg2);margin-top:2px}
.toast{position:fixed;bottom:14px;right:16px;background:var(--fg);color:var(--bg);padding:6px 10px;border-radius:5px;font-size:11px;opacity:0;transition:opacity .15s;pointer-events:none}
.toast.show{opacity:1}
.badge{padding:2px 6px;border-radius:9px;background:var(--sel);color:var(--fg2);font-size:10px}
"#;

const INLINE_JS: &str = r#"(()=>{
const data=JSON.parse(document.getElementById('pano-viz-data').textContent);
const stage=document.getElementById('stage'),svg=stage.querySelector('svg'),drawer=document.getElementById('drawer'),dBody=document.getElementById('d-body'),dTitle=document.getElementById('d-title'),qInput=document.getElementById('q'),toastEl=document.getElementById('toast');
const syncToken=document.body.dataset.syncToken||'';
let tx=0,ty=0,sc=1,drag=false,sx=0,sy=0,focusId=data.focus_card_id||null,diffOnly=!!data.diff_only;
const flowIds=new Set((data.stats&&data.stats.flow_card_ids)||[]);
const foldedPkgs=new Set((data.packages||[]).filter(p=>p.collapsed).map(p=>p.id));
function toast(m){toastEl.textContent=m;toastEl.classList.add('show');clearTimeout(toast._t);toast._t=setTimeout(()=>toastEl.classList.remove('show'),1800);}
function applyTransform(){svg.style.transform=`translate(${tx}px,${ty}px) scale(${sc})`;}
function fit(){const r=stage.getBoundingClientRect(),w=svg.viewBox.baseVal.width||800,h=svg.viewBox.baseVal.height||500;sc=Math.min(1.15,Math.max(0.25,Math.min((r.width-24)/w,(r.height-24)/h)));tx=Math.max(8,(r.width-w*sc)/2);ty=Math.max(8,(r.height-h*sc)/2);applyTransform();}
function postIntent(op,id){if(!syncToken)return;fetch('/intent?token='+encodeURIComponent(syncToken),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({op,id})}).catch(()=>{});}
function applyFocus(id){
  focusId=id;
  const flow=id&&id===data.focus_card_id?flowIds:new Set();
  const nbr=new Set(id?[id,...flow]:[]);
  if(id){for(const p of data.pills){if(p.src_card===id||p.dst_card===id){nbr.add(p.src_card);nbr.add(p.dst_card);}}}
  svg.querySelectorAll('.viz-card').forEach(el=>{
    const cid=el.dataset.cardId,hideDiff=diffOnly&&el.dataset.diff==='Unchanged'&&!nbr.has(cid);
    el.style.display=hideDiff?'none':'';
    el.setAttribute('opacity',!id||nbr.has(cid)?'1.00':'0.18');
  });
  svg.querySelectorAll('.viz-edge,.viz-pill').forEach(el=>{
    const s=el.dataset.srcCard,d=el.dataset.dstCard;
    el.setAttribute('opacity',!id||s===id||d===id||(flow.has(s)&&flow.has(d))?'1.00':'0.08');
  });
}
function showCard(id){
  const c=data.cards.find(x=>x.id===id);if(!c)return;
  applyFocus(id);postIntent('focus',id);
  dTitle.textContent=`${c.title} (${c.file_path}:${c.line_start})`;
  let h=`<div class="meta">${esc(c.signature||String(c.kind))} · pkg:${esc(c.package_id)} · diff:${esc(c.diff_status)}</div>`;
  h+=`<div class="row"><b>Ports (${c.ports.length})</b>${c.ports.map(p=>`<small>${esc(p.side.toUpperCase())} [${esc(p.kind.toUpperCase())}] ${esc(p.label)} :${p.line}</small>`).join('')}</div>`;
  const inc=data.pills.filter(p=>p.src_card===id||p.dst_card===id);
  h+=`<div class="row"><b>Incident Pills (${inc.length})</b>${inc.map(p=>`<small>${esc(p.src_card)} → ${esc(p.dst_card)} [${esc(p.port_kind.toUpperCase())} ×${p.edge_count}]</small>`).join('')}</div>`;
  dBody.innerHTML=h;drawer.classList.add('open');
}
function showPill(id){
  const p=data.pills.find(x=>x.id===id);if(!p)return;
  applyFocus(p.src_card);
  dTitle.textContent=`${p.port_kind.toUpperCase()} ×${p.edge_count} (${p.src_card} → ${p.dst_card})`;
  let h=`<div class="meta">confidence≥${p.confidence_min.toFixed(2)}${p.observed?' · observed ✓':''}${p.synthesized_by?' · synth:'+esc(p.synthesized_by):''}</div>`;
  if(p.guard_summary)h+=`<div class="row"><b>Guards</b><small>${esc(p.guard_summary)}</small></div>`;
  const list=p.edges.length?p.edges:[{file_path:'(summary)',line:0,label:`${p.src_port} → ${p.dst_port}`,confidence:p.confidence_min,diff_status:p.diff_status}];
  h+=list.map(e=>`<div class="row"><b>${esc(e.label)}</b><small>${esc(e.file_path)}:${e.line} · conf ${Number(e.confidence||1).toFixed(2)}${e.guard?' · '+esc(e.guard):''}</small></div>`).join('');
  dBody.innerHTML=h;drawer.classList.add('open');
}
function togglePkg(pkgId){
  if(foldedPkgs.has(pkgId))foldedPkgs.delete(pkgId);else foldedPkgs.add(pkgId);
  const fold=foldedPkgs.has(pkgId);
  svg.querySelectorAll(`.viz-card[data-pkg-id="${CSS.escape(pkgId)}"]`).forEach(el=>el.style.display=fold?'none':'');
  postIntent('toggle_pkg',pkgId);
  toast(`${pkgId}: ${fold?'collapsed':'expanded'}`);
}
function copyPacket(){
  const dirs=[...new Set(data.cards.map(c=>c.file_path.split('/').slice(0,-1).join('/')||'.'))].sort();
  const lines=['PATHS:'];dirs.forEach((d,i)=>lines.push(` @${i+1}=${d}/`));
  lines.push('FLOW:');
  data.pills.filter(p=>!p.hidden_transitive).forEach(p=>lines.push(` ${p.src_card} -[${p.port_kind.toUpperCase()} x${p.edge_count}]-> ${p.dst_card}${p.guard_summary?' ['+p.guard_summary+']':''}`));
  const txt=lines.join('\n');
  if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(txt).then(()=>toast('Copied @N/ Context Packet'));}
  else{const t=document.createElement('textarea');t.value=txt;document.body.appendChild(t);t.select();document.execCommand('copy');t.remove();toast('Copied @N/ Context Packet');}
}
function esc(s){return String(s).replace(/[&<>"']/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));}
stage.addEventListener('pointerdown',e=>{if(e.target.closest('.viz-card,.viz-pill,.viz-pkg'))return;drag=true;sx=e.clientX-tx;sy=e.clientY-ty;});
window.addEventListener('pointermove',e=>{if(!drag)return;tx=e.clientX-sx;ty=e.clientY-sy;applyTransform();});
window.addEventListener('pointerup',()=>{drag=false;});
stage.addEventListener('wheel',e=>{e.preventDefault();const f=e.deltaY<0?1.12:0.89,r=stage.getBoundingClientRect(),mx=e.clientX-r.left,my=e.clientY-r.top,ns=Math.min(3,Math.max(0.2,sc*f));tx=mx-(mx-tx)*(ns/sc);ty=my-(my-ty)*(ns/sc);sc=ns;applyTransform();},{passive:false});
svg.addEventListener('click',e=>{
  const p=e.target.closest('.viz-pill');if(p){showPill(p.dataset.pillId);return;}
  const c=e.target.closest('.viz-card');if(c){showCard(c.dataset.cardId);return;}
  const k=e.target.closest('.viz-pkg');if(k){togglePkg(k.dataset.pkgId);return;}
  applyFocus(null);drawer.classList.remove('open');
});
svg.addEventListener('dblclick',e=>{const c=e.target.closest('.viz-card');if(c)postIntent('open_editor',c.dataset.cardId);});
qInput.addEventListener('input',()=>{
  const q=qInput.value.trim().toLowerCase();
  if(!q){applyFocus(null);return;}
  const hits=new Set(data.cards.filter(c=>c.title.toLowerCase().includes(q)||c.file_path.toLowerCase().includes(q)||c.ports.some(p=>p.label.toLowerCase().includes(q))).map(c=>c.id));
  svg.querySelectorAll('.viz-card').forEach(el=>el.setAttribute('opacity',hits.has(el.dataset.cardId)?'1.00':'0.18'));
  svg.querySelectorAll('.viz-edge,.viz-pill').forEach(el=>el.setAttribute('opacity',hits.has(el.dataset.srcCard)||hits.has(el.dataset.dstCard)?'1.00':'0.08'));
});
document.getElementById('b-fit').onclick=fit;
document.getElementById('b-diff').onclick=function(){diffOnly=!diffOnly;this.classList.toggle('on',diffOnly);applyFocus(focusId);};
document.getElementById('b-theme').onclick=()=>{const t=document.documentElement.dataset.theme==='dark'?'light':'dark';document.documentElement.dataset.theme=t;};
document.getElementById('b-copy').onclick=copyPacket;
document.getElementById('d-close').onclick=()=>{drawer.classList.remove('open');applyFocus(null);};
window.addEventListener('keydown',e=>{
  if(e.key==='/'&&document.activeElement!==qInput){e.preventDefault();qInput.focus();}
  else if(e.key==='Escape'){qInput.value='';applyFocus(null);drawer.classList.remove('open');}
  else if(e.key===' '&&focusId&&document.activeElement!==qInput){e.preventDefault();postIntent('stage_basket',focusId);toast('Staged '+focusId);}
  else if(e.key==='y'&&document.activeElement!==qInput){copyPacket();}
});
if(syncToken){
  const es=new EventSource('/events?token='+encodeURIComponent(syncToken));
  es.addEventListener('focus_node',e=>{const d=JSON.parse(e.data);showCard(d.id);});
  es.addEventListener('select_pill',e=>{const d=JSON.parse(e.data);showPill(d.id);});
  es.addEventListener('toggle_diff',e=>{const d=JSON.parse(e.data);diffOnly=!!d.diff_only;applyFocus(focusId);});
  es.addEventListener('basket_update',e=>{const d=JSON.parse(e.data);document.getElementById('b-basket').textContent=`Basket: ${d.count}`;});
  es.addEventListener('graph_reload',()=>location.reload());
  es.addEventListener('shutdown',()=>{es.close();toast('TUI sync disconnected');});
}
fit();
})();"#;

/// Render a self-contained offline `.html` file (`~20-42 KB`, zero external network requests).
#[must_use]
pub fn render_html(graph: &VizGraph, theme: ThemeMode) -> String {
    render_html_with_sync(graph, theme, None)
}

/// Render the interactive `.html` view, optionally wired to a live `127.0.0.1:0` SSE/POST session.
#[must_use]
pub fn render_html_with_sync(
    graph: &VizGraph,
    theme: ThemeMode,
    sync_token: Option<&str>,
) -> String {
    let mut laid_out = graph.clone();
    if laid_out.stats.canvas_width <= 0.0 || laid_out.packages.iter().any(|p| p.rect.is_none()) {
        layout_graph(&mut laid_out);
    }

    let svg = render_laid_out_svg(&laid_out, theme);
    let json_raw = serde_json::to_string(&laid_out).unwrap_or_else(|_| String::from("{}"));
    // Prevent embedded JSON from terminating the enclosing <script> tag.
    let json_safe = json_raw.replace("</", "<\\/");
    let theme_attr = match theme {
        ThemeMode::Light => "light",
        ThemeMode::Dark => "dark",
    };
    let token_attr = sync_token.map(xml_escape).unwrap_or_default();
    let sync_badge = if sync_token.is_some() {
        "<span class=\"badge\" id=\"b-basket\">Live Sync</span>"
    } else {
        "<span class=\"badge\">Offline</span>"
    };

    format!(
        "<!doctype html>\n\
<html lang=\"en\" data-theme=\"{theme_attr}\">\n\
<head>\n\
<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
<title>Panograph · {repo} ({mode})</title>\n\
<style>{INLINE_CSS}</style>\n\
</head>\n\
<body data-sync-token=\"{token_attr}\">\n\
<div class=\"bar\">\n\
<strong>PANOGRAPH</strong>\n\
<span>{repo}</span>\n\
<span class=\"badge\">{mode}</span>\n\
{sync_badge}\n\
<div class=\"sp\"></div>\n\
<input id=\"q\" type=\"search\" placeholder=\"/ Search cards, ports...\" aria-label=\"Search\">\n\
<button id=\"b-diff\" type=\"button\">Diff</button>\n\
<button id=\"b-fit\" type=\"button\">Fit</button>\n\
<button id=\"b-theme\" type=\"button\">Theme</button>\n\
<button id=\"b-copy\" type=\"button\">Copy @N/</button>\n\
</div>\n\
<div class=\"main\">\n\
<div id=\"stage\" class=\"stage\">{svg}</div>\n\
<aside id=\"drawer\" class=\"drawer\">\n\
<div style=\"display:flex;align-items:center;gap:8px;margin-bottom:8px\"><h3 id=\"d-title\" style=\"flex:1;margin:0\"></h3><button id=\"d-close\" type=\"button\">×</button></div>\n\
<div id=\"d-body\"></div>\n\
</aside>\n\
</div>\n\
<div id=\"toast\" class=\"toast\"></div>\n\
<script id=\"pano-viz-data\" type=\"application/json\">{json_safe}</script>\n\
<script>{INLINE_JS}</script>\n\
</body>\n\
</html>\n",
        repo = xml_escape(&laid_out.repo_name),
        mode = laid_out.mode.label(),
    )
}
