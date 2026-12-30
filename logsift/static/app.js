"use strict";
const $ = id => document.getElementById(id);
const LEVELS = ["FATAL", "ERROR", "WARN", "INFO", "DEBUG", "TRACE", "UNKNOWN"];
const fmt = new Intl.NumberFormat("en");
const state = {report: null, file: "", page: 0, size: 25, group: null, allIssues: false, busy: false};
const safe = value => value == null ? "" : String(value);
function el(tag, cls, text) {
  const item = document.createElement(tag);
  if (cls) item.className = cls;
  if (text !== undefined) item.textContent = safe(text);
  return item;
}
function pill(level) { return el("span", "pill " + level, level); }
function timeLabel(value) {
  if (!value) return "—";
  return value.replace("T", " ").replace(/\.\d+Z$/, "").replace(/Z$/, "");
}
function setStatus(message, error = false) {
  $("input-status").textContent = message;
  $("input-status").classList.toggle("is-error", error);
}
function setBusy(busy) {
  state.busy = busy;
  for (const id of ["analyze", "demo", "file-input"]) $(id).disabled = busy;
  $("dropzone").setAttribute("aria-busy", String(busy));
  $("analyze").textContent = busy ? "Analyzing…" : "Analyze logs →";
  for (const id of ["clear", "export-csv", "export-json"]) $(id).disabled = busy || !state.report;
}
function resetFilters() {
  state.page = 0;
  state.group = null;
  state.allIssues = false;
  $("search").value = "";
  $("level-filter").value = "";
}
async function analyzeText(text, filename, demo = false) {
  if (state.busy) return;
  if (!text.trim()) { setStatus("Paste or choose a non-empty log file.", true); return; }
  if (new TextEncoder().encode(text).length > 10 * 1024 * 1024) { setStatus("File exceeds the 10 MiB limit.", true); return; }
  setBusy(true);
  setStatus("Parsing and grouping events…");
  try {
    const response = await fetch("/api/analyze", {method: "POST", headers: {"Content-Type": "text/plain; charset=utf-8"}, body: text});
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Analysis failed.");
    state.report = result;
    state.file = filename;
    resetFilters();
    $("source-name").textContent = (demo ? "Demo data · " : "") + filename + " · Redacted report";
    $("log-input").value = "";
    render();
    setStatus("Analyzed " + fmt.format(result.summary.entries) + " events.");
  } catch (err) {
    setStatus(err.message || "Unable to analyze logs.", true);
  } finally { setBusy(false); }
}
async function loadDemo() {
  try {
    const response = await fetch("/sample.log");
    if (!response.ok) throw new Error("Unable to load example.");
    await analyzeText(await response.text(), "sample.log", true);
  } catch (err) { setStatus(err.message, true); }
}
async function openFile(file) {
  if (!file || state.busy) return;
  if (file.size > 10 * 1024 * 1024) { setStatus("File exceeds the 10 MiB limit.", true); return; }
  try { await analyzeText(await file.text(), file.name); }
  catch (err) { setStatus("Unable to read the selected file.", true); }
}
function clearReport() {
  state.report = null; state.file = "";
  resetFilters();
  $("log-input").value = "";
  $("source-name").textContent = "Choose a log file or paste logs to begin.";
  setStatus("");
  setBusy(false);
  render();
}
function renderMetrics() {
  const s = state.report?.summary;
  const counts = s?.counts || {};
  const errors = (counts.ERROR || 0) + (counts.FATAL || 0);
  $("metric-total").textContent = s ? fmt.format(s.entries) : "—";
  $("metric-errors").textContent = s ? fmt.format(errors) : "—";
  $("metric-warnings").textContent = s ? fmt.format(counts.WARN) : "—";
  $("metric-groups").textContent = s ? fmt.format(s.issue_groups) : "—";
  $("metric-lines").textContent = s ? fmt.format(s.input_lines) + " input lines" : "Log events parsed";
  $("metric-error-percent").textContent = s && s.entries ? (100 * errors / s.entries).toFixed(1) + "% of entries" : "Share of entries";
}
function drawTimeline() {
  const canvas = $("timeline"), bounds = canvas.getBoundingClientRect(), ctx = canvas.getContext("2d");
  if (!bounds.width || !bounds.height) return;
  const dpr = window.devicePixelRatio || 1;
  canvas.width = Math.round(bounds.width*dpr); canvas.height = Math.round(bounds.height*dpr);
  ctx.scale(dpr, dpr);
  const w = bounds.width, h = bounds.height;
  const timeline = state.report?.timeline;
  const buckets = timeline?.buckets || [];
  $("chart-empty").hidden = !!buckets.length;
  if (!buckets.length) {
    $("timeline-caption").textContent = "Events by time (UTC)";
    $("chart-summary").textContent = "";
    return;
  }
  const step = timeline.bucket_seconds;
  const bucketName = step < 3600 ? (step/60) + " min" : step < 86400 ? (step/3600) + " hr" : (step/86400).toFixed(step % 86400 ? 1 : 0) + " day";
  $("timeline-caption").textContent = bucketName + " buckets · UTC";
  const timed = state.report.summary.timestamped_entries;
  $("chart-summary").textContent = fmt.format(timed) + " timestamped entries · " + fmt.format(state.report.summary.entries - timed) + " without timestamps";
  const left = 35, right = 8, top = 7, bottom = 30, yBase = h - bottom, graphH = h - top - bottom;
  const maximum = Math.max(1, ...buckets.map(b => LEVELS.reduce((sum,level) => sum+b[level],0)));
  const tick = Math.max(1, Math.ceil(maximum/4));
  const maxY = Math.ceil(maximum/tick)*tick;
  ctx.font = "10px system-ui,sans-serif"; ctx.fillStyle = "#748398"; ctx.strokeStyle = "#e7ebf0"; ctx.lineWidth = 1;
  for (let value = 0; value <= maxY; value += tick) {
    const y = yBase - value/maxY*graphH;
    ctx.textAlign = "right"; ctx.textBaseline = "middle";
    ctx.fillText(String(value), left-7, y);
    ctx.beginPath();ctx.moveTo(left,y);ctx.lineTo(w-right,y);ctx.stroke();
  }
  const slot = (w-left-right)/buckets.length, barW = Math.max(2,Math.min(27,slot*.68));
  buckets.forEach((b,i)=>{
    let y = yBase;
    const other = b.INFO+b.DEBUG+b.TRACE+b.UNKNOWN;
    for (const [count,col] of [[other,"#609c9a"],[b.WARN,"#e4aa50"],[b.ERROR+b.FATAL,"#c65c68"]]) {
      const barH = count/maxY*graphH;
      ctx.fillStyle=col;
      if (barH) ctx.fillRect(left+slot*(i+.5)-barW/2,y-barH,barW,barH);
      y-=barH;
    }
  });
  const nLabels = Math.min(buckets.length, w<420? 3:5);
  ctx.fillStyle="#748398";ctx.textAlign="center";ctx.textBaseline="top";
  for (let j=0;j<nLabels;j++) {
    const i=nLabels===1?0:Math.round(j*(buckets.length-1)/(nLabels-1));
    const stamp=buckets[i].start;
    const label=step>=86400 ? stamp.slice(5,10) : stamp.slice(11,16);
    const x=Math.max(left+14,Math.min(w-25,left+slot*(i+.5)));
    ctx.fillText(label,x,yBase+9);
  }
}
function renderSeverity() {
  const root = $("severity-list"); root.replaceChildren();
  const summary = state.report?.summary;
  LEVELS.forEach(level=>{
    const count=summary?.counts[level] || 0;
    const button=el("button","sev-row level-"+level+(($("level-filter").value===level)?" active":""));
    button.type="button";button.disabled=!summary;
    button.setAttribute("aria-pressed",String($("level-filter").value===level));
    const title=el("span","sev-label");title.append(el("i","level-dot"),document.createTextNode(level));
    const wrap=el("span","mini-bar"),meter=el("meter");
    meter.min=0;meter.max=summary?.entries||1;meter.value=count;
    meter.setAttribute("aria-label",level+" count: "+count);
    wrap.append(meter);button.append(title,wrap,el("span","sev-count",fmt.format(count)));
    button.addEventListener("click",()=>{
      $("level-filter").value=$("level-filter").value===level?"":level;
      state.page=0;state.group=null;renderFilters();renderIssues();renderEntries();
      $("entries-panel").scrollIntoView({behavior:"smooth",block:"start"});
    });
    root.append(button);
  });
}
function renderIssues() {
  const groups=state.report?.issues || [];
  const root=$("issue-list");root.replaceChildren();
  $("issue-count").textContent=fmt.format(groups.length)+" group"+(groups.length===1?"":"s");
  $("more-issues").hidden=groups.length<=5;
  $("more-issues").textContent=state.allIssues?"Show fewer issues":"Show all "+fmt.format(groups.length)+" groups";
  if (!groups.length) {
    root.append(el("div","empty-state",state.report?"No warnings or errors detected.":"Analyze logs to identify recurring issues."));
    return;
  }
  for (const group of (state.allIssues?groups:groups.slice(0,5))) {
    const button=el("button","issue-row"+(state.group===group.id?" active":""));
    button.type="button";
    const severity=el("div");severity.append(pill(group.level));
    const desc=el("span","issue-description");
    desc.append(el("span","issue-message",group.example),el("span","issue-context",(group.source||"Unknown source")+" · First example line "+group.lines[0]));
    const count=el("span","occurrences");count.append(el("strong",null,fmt.format(group.count)),document.createTextNode(group.count===1?"occurrence":"occurrences"));
    button.append(severity,desc,count,el("span","issue-arrow","›"));
    button.addEventListener("click",()=>{
      state.group=group.id;state.page=0;$("search").value="";$("level-filter").value="";
      renderFilters();renderIssues();renderEntries();
      $("entries-panel").scrollIntoView({behavior:"smooth",block:"start"});
    });
    root.append(button);
  }
}
function renderFilters() {
  renderSeverity();
  const group=state.report?.issues.find(g=>g.id===state.group);
  $("group-filter").hidden=!group;
  $("group-label").textContent=group?"Issue group: "+group.example:"";
}
function openDetail(entry) {
  $("detail-line").textContent="LINE "+entry.line;
  $("detail-meta").replaceChildren(pill(entry.level),document.createTextNode("  "+timeLabel(entry.timestamp)+"  ·  "+(entry.source||"Unknown source")));
  $("detail-message").textContent=entry.message;
  $("detail-extra-section").hidden=!entry.detail;
  $("detail-extra").textContent=entry.detail;
  $("detail").showModal();
}
function renderEntries() {
  const level=$("level-filter").value;
  const query=$("search").value.trim().toLowerCase();
  const entries=(state.report?.entries||[]).filter(e=>{
    if (level && e.level!==level) return false;
    if (state.group && e.group_id!==state.group) return false;
    return !query || [e.message,e.source,e.detail,e.timestamp,e.level,e.line].some(v=>safe(v).toLowerCase().includes(query));
  });
  state.page=Math.min(state.page,Math.max(0,Math.ceil(entries.length/state.size)-1));
  const a=state.page*state.size,b=Math.min(a+state.size,entries.length);
  const root=$("entries");root.replaceChildren();
  for(const entry of entries.slice(a,b)) {
    const row=el("tr");
    const levelCell=el("td");levelCell.append(pill(entry.level));
    const msg=el("td"), btn=el("button","entry-link",entry.message||"(empty message)");
    btn.type="button";btn.title="View entry details";btn.addEventListener("click",()=>openDetail(entry));msg.append(btn);
    row.append(el("td",null,entry.line),el("td",null,timeLabel(entry.timestamp)),levelCell,el("td",null,entry.source||"—"),msg);
    root.append(row);
  }
  if (!entries.length) {
    const row=el("tr"),cell=el("td","empty-state",state.report?"No entries match your filters.":"No logs loaded.");cell.colSpan=5;row.append(cell);root.append(row);
  }
  $("entry-count").textContent=fmt.format(entries.length)+" of "+fmt.format(state.report?.summary.entries||0)+" entries";
  $("page-summary").textContent=entries.length?"Showing "+fmt.format(a+1)+"–"+fmt.format(b)+" of "+fmt.format(entries.length):"No entries";
  $("prev").disabled=state.page===0;$("next").disabled=b>=entries.length;
}
function render(){renderMetrics();drawTimeline();renderFilters();renderIssues();renderEntries();}
function csvCell(value) {
  let str=safe(value);
  if (/^[=+\-@]/.test(str.trimStart()) || /^[\t\r\n]/.test(str)) str="'"+str;
  return '"'+str.replace(/"/g,'""')+'"';
}
function exportReport(kind) {
  if(!state.report)return;
  const cols=["line","timestamp","level","source","message","detail"];
  const data=kind==="json"?JSON.stringify(state.report,null,2):[cols.map(csvCell).join(","),...state.report.entries.map(e=>cols.map(c=>csvCell(e[c])).join(","))].join("\r\n");
  const blob=new Blob([data],{type:kind==="json"?"application/json":"text/csv;charset=utf-8"});
  const url=URL.createObjectURL(blob),link=el("a");
  link.href=url;link.download="logsift-report."+kind;document.body.append(link);link.click();link.remove();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
}
$("analyze").addEventListener("click",()=>analyzeText($("log-input").value,"Pasted logs"));
$("demo").addEventListener("click",loadDemo);
$("clear").addEventListener("click",clearReport);
$("file-input").addEventListener("change",e=>{const f=e.target.files[0];e.target.value="";openFile(f);});
const dropzone=$("dropzone");
for(const event of ["dragenter","dragover"])dropzone.addEventListener(event,e=>{e.preventDefault();dropzone.classList.add("drag");});
for(const event of ["dragleave","drop"])dropzone.addEventListener(event,e=>{e.preventDefault();dropzone.classList.remove("drag");});
dropzone.addEventListener("drop",e=>openFile(e.dataTransfer.files[0]));
$("search").addEventListener("input",()=>{state.page=0;renderEntries();});
$("level-filter").addEventListener("change",()=>{state.page=0;state.group=null;renderFilters();renderIssues();renderEntries();});
$("remove-group").addEventListener("click",()=>{state.group=null;state.page=0;renderFilters();renderIssues();renderEntries();});
$("more-issues").addEventListener("click",()=>{state.allIssues=!state.allIssues;renderIssues();});
$("prev").addEventListener("click",()=>{state.page--;renderEntries();});
$("next").addEventListener("click",()=>{state.page++;renderEntries();});
$("detail-close").addEventListener("click",()=>$("detail").close());
$("export-json").addEventListener("click",()=>exportReport("json"));
$("export-csv").addEventListener("click",()=>exportReport("csv"));
new ResizeObserver(drawTimeline).observe($("timeline"));
render();loadDemo();
