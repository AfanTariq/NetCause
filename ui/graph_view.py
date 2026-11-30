"""Standalone interactive graph page (vis-network)."""
import json

TEMPLATE = """<!doctype html>
<html><head><meta charset="utf-8"><title>__TITLE__</title>
<script src="https://unpkg.com/vis-network@9.1.9/standalone/umd/vis-network.min.js"></script>
<style>
 body{margin:0;font-family:system-ui,Segoe UI,sans-serif}
 #wrap{display:flex;height:100vh}
 #net{flex:1;border-right:1px solid #ccc}
 aside{width:380px;padding:12px;overflow:auto;background:#fafafa}
 pre{white-space:pre-wrap;word-break:break-all;font-size:12px}
 .legend span{display:inline-block;margin-right:8px;font-size:12px}
</style></head><body>
<div id="wrap"><div id="net"></div>
<aside>
 <b>__TITLE__</b>
 <div class="legend"><span style="color:#3b82f6">apache</span><span style="color:#10b981">auth</span>
  <span style="color:#f59e0b">dns</span><span style="color:#8b5cf6">vpn</span>
  <span style="color:#ef4444">IP</span><span style="color:#14b8a6">account</span></div>
 <h4>Relationship types</h4><div id="filters"></div>
 <h4 id="dt">Click a node or a link</h4><pre id="dd"></pre>
</aside></div>
<script>
const G = __DATA__;
const CATS = {direct_identifier:"Direct identifier match", multi_field:"Multi-field correlation", single_field:"Single-field correlation", temporal_association:"Temporal association"};
const nodes = new vis.DataSet(G.nodes);
const edges = new vis.DataSet(G.edges);
const net = new vis.Network(document.getElementById("net"), {nodes, edges}, {
  physics:{stabilization:{iterations:200}},
  interaction:{hover:true},
  edges:{smooth:{type:"dynamic"}, font:{size:11}},
  groups:{
    apache:{color:"#3b82f6",font:{color:"#fff"}}, auth:{color:"#10b981",font:{color:"#fff"}},
    dns:{color:"#f59e0b",font:{color:"#fff"}}, vpn:{color:"#8b5cf6",font:{color:"#fff"}},
    ip:{color:"#ef4444",shape:"diamond"}, user:{color:"#14b8a6",shape:"triangle"}
  }
});
function fmt(o){return Object.entries(o).map(([k,v]) => k+": "+(v!==null && typeof v==="object" ? JSON.stringify(v) : v)).join("\\n");}
function show(title, obj){document.getElementById("dt").textContent = title; document.getElementById("dd").textContent = fmt(obj);}
net.on("click", p => {
  if (p.nodes.length) { const n = nodes.get(p.nodes[0]); show(n.label, n.details); }
  else if (p.edges.length) { const e = edges.get(p.edges[0]); show(e.label || "link", e.details || {}); }
});
const box = document.getElementById("filters");
Object.entries(CATS).forEach(([key, label]) => {
  const l = document.createElement("label"); l.style.display = "block";
  const c = document.createElement("input"); c.type = "checkbox"; c.checked = true;
  c.onchange = () => edges.update(G.edges.filter(e => e.category === key).map(e => ({id:e.id, hidden:!c.checked})));
  l.append(c, " " + label); box.append(l);
});
</script></body></html>"""


def render_graph_html(graph, title="NetCause relationship graph"):
    data = json.dumps(graph).replace("</", "<\\/")
    return TEMPLATE.replace("__TITLE__", title).replace("__DATA__", data)