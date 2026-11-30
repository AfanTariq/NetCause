"""Standalone interactive graph page (vis-network) with filters."""
import json

TEMPLATE = """<!doctype html>
<html><head><meta charset="utf-8"><title>__TITLE__</title>
<script src="https://unpkg.com/vis-network@9.1.9/standalone/umd/vis-network.min.js"></script>
<style>
 body{margin:0;font-family:system-ui,Segoe UI,sans-serif}
 #wrap{display:flex;height:100vh}
 #net{flex:1;border-right:1px solid #ccc}
 aside{width:380px;padding:12px;overflow:auto;background:#fafafa;font-size:13px}
 pre{white-space:pre-wrap;word-break:break-all;font-size:12px}
 h4{margin:12px 0 4px}
 label{display:block}
 input[type=text]{width:95%;padding:4px}
</style></head><body>
<div id="wrap"><div id="net"></div>
<aside>
 <b>__TITLE__</b>
 <div id="counts"></div>
 <h4>Search</h4><input type="text" id="q" placeholder="IP, account or text, then Enter">
 <h4>Log sources</h4><div id="sources"></div>
 <h4>Relationship types</h4><div id="filters"></div>
 <h4>Minimum score: <span id="sv">0</span></h4><input type="range" id="score" min="0" max="100" value="0" style="width:95%">
 <h4>Display</h4><label><input type="checkbox" id="ent" checked> show IP and account nodes</label>
 <h4 id="dt">Click a node or a link</h4><pre id="dd"></pre>
</aside></div>
<script>
const G = __DATA__;
const CATS = {direct_identifier:"Direct identifier match", multi_field:"Multi-field correlation", single_field:"Single-field correlation", temporal_association:"Temporal association"};
const COLORS = {apache:"#3b82f6", auth:"#10b981", dns:"#f59e0b", vpn:"#8b5cf6", suricata:"#475569", firewall:"#0ea5e9"};
const nodes = new vis.DataSet(G.nodes);
const edges = new vis.DataSet(G.edges);
const groups = {ip:{color:"#ef4444",shape:"diamond"}, user:{color:"#14b8a6",shape:"triangle"}};
Object.entries(COLORS).forEach(([k, c]) => groups[k] = {color:c, font:{color:"#fff"}});
const net = new vis.Network(document.getElementById("net"), {nodes, edges}, {
  physics:{stabilization:{iterations:200}}, interaction:{hover:true},
  edges:{smooth:{type:"dynamic"}, font:{size:11, vadjust:-8}}, groups:groups
});

const nodeById = {};
G.nodes.forEach(n => nodeById[n.id] = n);
const sourcesPresent = [...new Set(G.nodes.filter(n => n.kind === "event").map(n => n.group))].sort();
const catOn = {}, srcOn = {};
Object.keys(CATS).forEach(k => catOn[k] = true);
sourcesPresent.forEach(s => srcOn[s] = true);

function fmt(o){return Object.entries(o).map(([k,v]) => k+": "+(v!==null && typeof v==="object" ? JSON.stringify(v) : v)).join("\\n");}
function show(title, obj){document.getElementById("dt").textContent = title; document.getElementById("dd").textContent = fmt(obj);}
net.on("click", p => {
  if (p.nodes.length) { const n = nodes.get(p.nodes[0]); show(n.label, n.details); }
  else if (p.edges.length) { const e = edges.get(p.edges[0]); show(e.label || "link", e.details || {}); }
});

function eventVisible(id){const n = nodeById[id]; return n && n.kind === "event" && srcOn[n.group];}

function apply(){
  const minScore = +document.getElementById("score").value;
  const showEnt = document.getElementById("ent").checked;
  document.getElementById("sv").textContent = minScore;
  let shownEdges = 0;
  edges.update(G.edges.map(e => {
    let hidden;
    if (e.kind === "correlation") {
      hidden = !catOn[e.category] || e.details.score < minScore || !eventVisible(e.from) || !eventVisible(e.to);
      if (!hidden) shownEdges++;
    } else {
      hidden = !showEnt || !eventVisible(e.from);
    }
    return {id:e.id, hidden:hidden};
  }));
  nodes.update(G.nodes.map(n => ({id:n.id, hidden: n.kind === "event" ? !srcOn[n.group] : !showEnt})));
  document.getElementById("counts").textContent = shownEdges + " of " + G.edges.filter(e => e.kind === "correlation").length + " relationships shown";
}

function checkbox(box, label, state, key, color){
  const l = document.createElement("label");
  const c = document.createElement("input"); c.type = "checkbox"; c.checked = true;
  c.onchange = () => {state[key] = c.checked; apply();};
  l.append(c, " " + label);
  if (color) l.style.borderLeft = "6px solid " + color, l.style.paddingLeft = "4px";
  box.append(l);
}
sourcesPresent.forEach(s => checkbox(document.getElementById("sources"), s, srcOn, s, COLORS[s]));
Object.entries(CATS).forEach(([k, label]) => checkbox(document.getElementById("filters"), label, catOn, k));
document.getElementById("score").oninput = apply;
document.getElementById("ent").onchange = apply;

document.getElementById("q").addEventListener("keydown", ev => {
  if (ev.key !== "Enter") return;
  const q = ev.target.value.trim().toLowerCase();
  if (!q) { net.unselectAll(); return; }
  const hits = G.nodes.filter(n => !nodes.get(n.id).hidden &&
      (n.label.toLowerCase().includes(q) || JSON.stringify(n.details || {}).toLowerCase().includes(q))).map(n => n.id);
  net.selectNodes(hits);
  if (hits.length) net.focus(hits[0], {scale:1.0, animation:true});
  document.getElementById("dt").textContent = hits.length + " node(s) match '" + q + "'";
  document.getElementById("dd").textContent = "";
});
apply();
</script></body></html>"""


def render_graph_html(graph, title="NetCause relationship graph"):
    data = json.dumps(graph).replace("</", "<\\/")
    return TEMPLATE.replace("__TITLE__", title).replace("__DATA__", data)