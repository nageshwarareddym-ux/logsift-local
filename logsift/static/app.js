"use strict";
const $ = id => document.getElementById(id);
const LEVELS = ["FATAL", "ERROR", "WARN", "INFO", "DEBUG", "TRACE", "UNKNOWN"];
const fmt = new Intl.NumberFormat("en");
const FORMATS = {"spring-boot":"Spring Boot","wildfly-jboss":"WildFly / JBoss","json":"JSON","http-access":"HTTP access","text":"Plain text","unknown":"Unknown"};
const state = {report: null, file: "", page: 0, size: 25, group: null, code: null, deploymentFilter: null, allIssues: false, allCodes: false, busy: false,
  selectedArtifact: null, selectedAttempt: null, artifactPage: 0, attemptPage: 0};
const OUTCOMES = {"incomplete":"Incomplete", "failed":"Failed", "rolled-back":"Rolled back", "deployed":"Deployed", "not-observed":"Not observed"};
const EVENT_NAMES = {"started":"Start observed","phase-failed":"Phase failure","failed":"Failure","rolled-back":"Rollback","deployed":"Deployed","redeployed":"Redeployed","stopped":"Stopped","undeployed":"Undeployed","undeploy-rollback":"Undeploy rollback","replacement":"Replacement","replacement-rollback":"Replacement rollback"};
const safe = value => value == null ? "" : String(value);
function el(tag, cls, text) {
  const item = document.createElement(tag);
  if (cls) item.className = cls;
  if (text !== undefined) item.textContent = safe(text);
  return item;
}
function pill(level) { return el("span", "pill " + level, level); }
function timeLabel(value, clockTime = "") {
  if (!value) return clockTime ? clockTime + " (date unknown)" : "—";
  return value.replace("T", " ").replace(/Z$/, "");
}
function setStatus(message, error = false) {
  $("input-status").textContent = message;
  $("input-status").classList.toggle("is-error", error);
}
function setBusy(busy) {
  state.busy = busy;
  for (const id of ["analyze", "demo", "middleware-demo", "deployment-demo", "file-input", "naive-offset"]) $(id).disabled = busy;
  $("dropzone").setAttribute("aria-busy", String(busy));
  $("analyze").textContent = busy ? "Analyzing…" : "Analyze logs →";
  for (const id of ["clear", "export-csv", "export-json"]) $(id).disabled = busy || !state.report;
}
function resetFilters() {
  state.page = 0;
  state.group = null;
  state.code = null;
  state.deploymentFilter = null;
  state.selectedArtifact = null; state.selectedAttempt = null; state.artifactPage = 0; state.attemptPage = 0;
  state.allIssues = false;
  state.allCodes = false;
  $("search").value = "";
  $("level-filter").value = "";
  $("format-filter").value = "";
}
async function analyzeText(text, filename, demo = false) {
  if (state.busy) return;
  if (!text.trim()) { setStatus("Paste or choose a non-empty log file.", true); return; }
  if (new TextEncoder().encode(text).length > 10 * 1024 * 1024) { setStatus("File exceeds the 10 MiB limit.", true); return; }
  setBusy(true);
  setStatus("Parsing and grouping events…");
  try {
    const response = await fetch("/api/analyze", {method: "POST", headers: {"Content-Type": "text/plain; charset=utf-8", "X-LogSift-Timezone": $("naive-offset").value.trim() || "UTC"}, body: text});
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Analysis failed.");
    state.report = result;
    state.file = filename;
    resetFilters();
    $("source-name").textContent = (demo ? "Demo data · " : "") + filename + " · Redacted report · naive timestamps: " + result.summary.naive_timezone;
    $("log-input").value = "";
    render();
    setStatus("Analyzed " + fmt.format(result.summary.entries) + " events.");
  } catch (err) {
    setStatus(err.message || "Unable to analyze logs.", true);
  } finally { setBusy(false); }
}
async function loadDemo(filename = "sample.log") {
  try {
    const response = await fetch("/" + filename);
    if (!response.ok) throw new Error("Unable to load example.");
    await analyzeText(await response.text(), filename, true);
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
    $("chart-summary").textContent = state.report?.diagnostics.clock_only_entries ? "Time-only events have no date and cannot be plotted." : "";
    return;
  }
  const step = timeline.bucket_seconds;
  const bucketName = step < 3600 ? (step/60) + " min" : step < 86400 ? (step/3600) + " hr" : (step/86400).toFixed(step % 86400 ? 1 : 0) + " day";
  $("timeline-caption").textContent = bucketName + " buckets · UTC";
  const timed = state.report.summary.timestamped_entries;
  $("chart-summary").textContent = fmt.format(timed) + " timestamped entries · " + fmt.format(state.report.summary.entries - timed) + " without dated timestamps";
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
      state.page=0;state.group=null;state.code=null;renderFilters();renderIssues();renderEntries();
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
    desc.append(el("span","issue-message",group.example),el("span","issue-context",[group.source||"Unknown source",group.subsystem,group.application,group.deployment_name,"First example line "+group.lines[0]].filter(Boolean).join(" · ")));
    const count=el("span","occurrences");count.append(el("strong",null,fmt.format(group.count)),document.createTextNode(group.count===1?"occurrence":"occurrences"));
    button.append(severity,desc,count,el("span","issue-arrow","›"));
    button.addEventListener("click",()=>{
      state.group=group.id;state.code=null;state.deploymentFilter=null;state.page=0;$("search").value="";$("level-filter").value="";$("format-filter").value="";
      renderFilters();renderIssues();renderEntries();
      $("entries-panel").scrollIntoView({behavior:"smooth",block:"start"});
    });
    root.append(button);
  }
}
function selectDiagnostic(format, code) {
  state.group=null;state.code=code;state.deploymentFilter=null;state.page=0;
  $("search").value="";$("level-filter").value="";$("format-filter").value=format;
  renderFilters();renderIssues();renderEntries();
  $("entries-panel").scrollIntoView({behavior:"smooth",block:"start"});
}
function renderDiagnostics() {
  const diagnostics=state.report?.diagnostics;
  const formats=$("detected-formats"), codes=$("diagnostic-codes");
  formats.replaceChildren();codes.replaceChildren();
  const items=Object.entries(diagnostics?.formats||{}).sort((a,b)=>b[1]-a[1]);
  for (const [name,count] of items) {
    const button=el("button","format-chip"+($("format-filter").value===name?" active":""));
    button.type="button";button.setAttribute("aria-pressed",String($("format-filter").value===name));
    button.append(el("span",null,FORMATS[name]||name),el("strong",null,fmt.format(count)));
    button.addEventListener("click",()=>selectDiagnostic($("format-filter").value===name?"":name,null));
    formats.append(button);
  }
  if (!items.length) formats.append(el("span","empty-diagnostic","No formats detected."));
  const codeItems=diagnostics?.message_codes||[];
  $("more-codes").hidden=codeItems.length<=6;
  $("more-codes").textContent=state.allCodes?"Show fewer codes":"Show all "+fmt.format(codeItems.length)+" detected codes";
  for (const item of (state.allCodes?codeItems:codeItems.slice(0,6))) {
    const button=el("button","code-row"+(state.code===item.code?" active":""));button.type="button";
    const desc=el("span","code-description");
    desc.append(el("strong","code-id",item.code),el("span",null,item.subsystem||"Unclassified code family"));
    button.append(desc,el("strong","code-count",fmt.format(item.count)),el("span","issue-arrow","›"));
    button.addEventListener("click",()=>selectDiagnostic("",state.code===item.code?null:item.code));
    codes.append(button);
  }
  if (!codeItems.length) codes.append(el("div","empty-state","No recognized middleware message codes."));
}
function renderFilters() {
  renderSeverity();renderDiagnostics();
  const group=state.report?.issues.find(g=>g.id===state.group);
  $("group-filter").hidden=!group&&!state.code&&!state.deploymentFilter;
  $("group-label").textContent=group?"Issue group: "+group.example:state.code?"Message code: "+state.code:state.deploymentFilter?state.deploymentFilter.label:"";
}
function outcomePill(outcome) {
  return el("span","outcome-pill outcome-"+outcome,OUTCOMES[outcome]||outcome);
}
function chooseArtifact(artifact) {
  state.selectedArtifact=artifact.id;
  const ordered=[...artifact.attempts].reverse();
  const preferred=ordered.find(a=>a.outcome==="failed"||a.outcome==="rolled-back")||ordered[0];
  state.selectedAttempt=preferred?.id||null;
  state.attemptPage=preferred?Math.floor(ordered.indexOf(preferred)/4):0;
}
function filterDeployment(type,id,label) {
  state.deploymentFilter={type,id,label};state.group=null;state.code=null;state.page=0;
  $("search").value="";$("format-filter").value="";$("level-filter").value="";
  renderFilters();renderIssues();renderEntries();
  $("entries-panel").scrollIntoView({behavior:"smooth",block:"start"});
}
function renderDeployments() {
  const data=state.report?.deployments;
  const summary=data?.summary;
  const artifacts=data?.artifacts||[];
  const summaryEl=$("deployment-summary");
  summaryEl.replaceChildren();
  $("deployment-empty").hidden=!!summary?.events;
  $("deployment-grid").hidden=!artifacts.length;
  summaryEl.hidden=!summary?.events;
  $("unassigned-filter").hidden=!summary?.unassigned_events;
  $("unassigned-filter").textContent=summary?fmt.format(summary.unassigned_events)+" unassigned event"+(summary.unassigned_events===1?"":"s"):"";
  if(!summary?.events)return;
  for(const [label,value,cls] of [["Artifacts",summary.artifacts,""],["Observed attempts",summary.attempts,""],["Failed / rolled back",summary.failed_attempts,"failure"],["Later success observed",summary.recovery_observed_artifacts,"success"]]) {
    const metric=el("div","deployment-metric "+cls);metric.append(el("span",null,label),el("strong",null,fmt.format(value)));summaryEl.append(metric);
  }
  if(!artifacts.length)return;
  let selected=artifacts.find(a=>a.id===state.selectedArtifact);
  if(!selected){selected=artifacts[0];chooseArtifact(selected);}
  const perPage=6;
  state.artifactPage=Math.max(0,Math.min(state.artifactPage,Math.ceil(artifacts.length/perPage)-1));
  const start=state.artifactPage*perPage,end=Math.min(start+perPage,artifacts.length);
  $("artifact-count").textContent=fmt.format(artifacts.length);
  $("artifact-page-label").textContent=(start+1)+"–"+end+" of "+artifacts.length;
  $("artifact-prev").disabled=start===0;$("artifact-next").disabled=end===artifacts.length;
  const root=$("deployment-artifacts-list");root.replaceChildren();
  for(const artifact of artifacts.slice(start,end)) {
    const button=el("button","artifact-row"+(artifact.id===selected.id?" active":""));button.type="button";
    button.setAttribute("aria-pressed",String(artifact.id===selected.id));
    const head=el("span","artifact-row-head");head.append(el("strong",null,artifact.name),outcomePill(artifact.latest_outcome));
    const context=el("span","artifact-row-context",artifact.attempt_count+" attempt"+(artifact.attempt_count===1?"":"s")+" · "+artifact.failed_attempts+" failed · "+(EVENT_NAMES[artifact.last_event]||artifact.last_event));
    button.append(head,context);
    if(artifact.recovery_observed)button.append(el("span","recovery-note","Later deployment success observed"));
    button.addEventListener("click",()=>{chooseArtifact(artifact);renderDeployments();});
    root.append(button);
  }
  $("artifact-name").textContent=selected.name;
  $("artifact-context").textContent=(selected.runtime_names.length?"Runtime: "+selected.runtime_names.join(", ")+" · ":"")+"Last event: "+(EVENT_NAMES[selected.last_event]||selected.last_event)+" · line "+selected.last_line;
  const attempts=[...selected.attempts].reverse();
  const size=4;
  state.attemptPage=Math.max(0,Math.min(state.attemptPage,Math.ceil(attempts.length/size)-1));
  const aStart=state.attemptPage*size,aEnd=Math.min(aStart+size,attempts.length);
  $("attempt-count").textContent=fmt.format(attempts.length);
  $("attempt-page-label").textContent=attempts.length?(aStart+1)+"–"+aEnd+" of "+attempts.length:"No attempts";
  $("attempt-pagination").hidden=attempts.length<=size;
  $("attempt-prev").disabled=aStart===0;$("attempt-next").disabled=aEnd===attempts.length;
  const attemptRoot=$("deployment-attempt-list");attemptRoot.replaceChildren();
  let selectedAttempt=attempts.find(a=>a.id===state.selectedAttempt);
  if(!selectedAttempt&&attempts.length){chooseArtifact(selected);selectedAttempt=attempts.find(a=>a.id===state.selectedAttempt);}
  for(const attempt of attempts.slice(aStart,aEnd)) {
    const button=el("button","attempt-row"+(attempt.id===state.selectedAttempt?" active":""));button.type="button";
    button.setAttribute("aria-pressed",String(attempt.id===state.selectedAttempt));
    const metadata=el("span","attempt-row-text");
    metadata.append(el("strong",null,"Attempt "+attempt.number),el("span",null,(attempt.start_observed?"Start observed":"Start missing")+" · lines "+attempt.first_line+"–"+attempt.last_line));
    button.append(metadata,outcomePill(attempt.outcome));
    button.addEventListener("click",()=>{state.selectedAttempt=attempt.id;renderDeployments();});
    attemptRoot.append(button);
  }
  if(!attempts.length)attemptRoot.append(el("div","empty-diagnostic","Only lifecycle events were observed; no deployment attempt was identified."));
  $("attempt-evidence").hidden=!selectedAttempt;
  if(!selectedAttempt)return;
  $("attempt-heading").textContent="Attempt "+selectedAttempt.number+" evidence";
  const facts=$("attempt-facts");facts.replaceChildren();
  const values=[["Outcome",OUTCOMES[selectedAttempt.outcome]],["Start",selectedAttempt.start_observed?"Observed at line "+selectedAttempt.start_line:"Not captured"],
    ["Observed duration",selectedAttempt.duration_seconds==null?"Not available":selectedAttempt.duration_seconds+" s"],
    ["Phase",selectedAttempt.phases.join(", ")||"Not captured"],["Child modules",selectedAttempt.subdeployments.join(", ")],
    ["Message codes",selectedAttempt.message_codes.join(", ")],["Exceptions",selectedAttempt.exceptions.join(", ")]];
  for(const [label,value] of values)if(value)facts.append(el("dt",null,label),el("dd",null,value));
  const signals=$("attempt-signals");signals.replaceChildren();
  if(selectedAttempt.signals.length) {
    signals.append(el("h4","signal-heading","Evidence-based checks"));
    for(const clue of selectedAttempt.signals) {
      const row=el("div","deployment-clue");const title=el("div","clue-title");
      title.append(el("strong",null,clue.label),el("span",null,"Line "+clue.line));
      row.append(title,el("p","clue-match","Matched: "+clue.match),el("p","clue-check",clue.check));
      signals.append(row);
    }
  } else {
    signals.append(el("p","empty-diagnostic",selectedAttempt.failure_events?"No specific clue matched. Inspect the full failure description and nested causes.":"No failure clues in this observed attempt."));
  }
}
function openDetail(entry) {
  $("detail-line").textContent="LINE "+entry.line;
  const meta=$("detail-meta");meta.replaceChildren(pill(entry.level),document.createTextNode("  "+timeLabel(entry.timestamp,entry.clock_time)+"  ·  "+(FORMATS[entry.format]||entry.format)));
  const grid=el("dl","detail-grid");
  for(const [label,value] of [["Logger / source",entry.source],["Thread",entry.thread],["Application",entry.application],["PID",entry.pid],["Message codes",entry.message_codes?.join(", ")],["Subsystem",entry.subsystem],["Deployment",entry.deployment_name],["Deployment event",EVENT_NAMES[entry.deployment_event]],["Deployment phase",entry.deployment_phase],["Child modules",entry.deployment_subdeployments?.join(", ")],["Deployment exceptions",entry.deployment_exceptions?.join(", ")],["Assignment",entry.deployment_unassigned_reason]]) {
    if(value)grid.append(el("dt",null,label),el("dd",null,value));
  }
  meta.append(grid);
  if(entry.deployment_signal_evidence?.length){
    const clues=el("div","detail-clues");
    for(const signal of entry.deployment_signal_evidence) {
      const label=state.report.deployments.signal_catalog[signal.id]?.label||signal.id;
      clues.append(el("p",null,label+" · matched "+signal.match));
    }
    meta.append(clues);
  }
  $("detail-message").textContent=entry.message;
  $("detail-extra-section").hidden=!entry.detail;
  $("detail-extra").textContent=entry.detail;
  $("detail").showModal();
}
function renderEntries() {
  const level=$("level-filter").value;
  const format=$("format-filter").value;
  const query=$("search").value.trim().toLowerCase();
  const entries=(state.report?.entries||[]).filter(e=>{
    if (level && e.level!==level) return false;
    if (format && e.format!==format) return false;
    if (state.code && !e.message_codes?.includes(state.code)) return false;
    const deployment=state.deploymentFilter;
    if (deployment?.type==="artifact" && e.deployment_id!==deployment.id) return false;
    if (deployment?.type==="attempt" && e.deployment_attempt_id!==deployment.id) return false;
    if (deployment?.type==="unassigned" && !e.deployment_unassigned_reason) return false;
    if (state.group && e.group_id!==state.group) return false;
    return !query || [e.message,e.source,e.detail,e.timestamp,e.level,e.line,e.thread,e.application,e.pid,e.message_codes,e.subsystem,e.clock_time,e.format,e.deployment_name,e.deployment_event,e.deployment_phase,e.deployment_subdeployments,e.deployment_exceptions,e.deployment_signals].some(v=>safe(v).toLowerCase().includes(query));
  });
  state.page=Math.min(state.page,Math.max(0,Math.ceil(entries.length/state.size)-1));
  const a=state.page*state.size,b=Math.min(a+state.size,entries.length);
  const root=$("entries");root.replaceChildren();
  for(const entry of entries.slice(a,b)) {
    const row=el("tr");
    const levelCell=el("td");levelCell.append(pill(entry.level));
    const msg=el("td"), btn=el("button","entry-link",entry.message||"(empty message)");
    btn.type="button";btn.title="View entry details";btn.addEventListener("click",()=>openDetail(entry));msg.append(btn);
    const source=el("td");const logger=el("span","entry-source",entry.source||"—");logger.title=entry.source||"Unknown source";source.append(logger);
    if(entry.thread){const thread=el("span","entry-thread",entry.thread);thread.title=entry.thread;source.append(thread);}
    row.append(el("td",null,entry.line),el("td",null,timeLabel(entry.timestamp,entry.clock_time)),levelCell,source,msg);
    root.append(row);
  }
  if (!entries.length) {
    const row=el("tr"),cell=el("td","empty-state",state.report?"No entries match your filters.":"No logs loaded.");cell.colSpan=5;row.append(cell);root.append(row);
  }
  $("entry-count").textContent=fmt.format(entries.length)+" of "+fmt.format(state.report?.summary.entries||0)+" entries";
  $("page-summary").textContent=entries.length?"Showing "+fmt.format(a+1)+"–"+fmt.format(b)+" of "+fmt.format(entries.length):"No entries";
  $("prev").disabled=state.page===0;$("next").disabled=b>=entries.length;
}
function render(){renderMetrics();drawTimeline();renderDeployments();renderFilters();renderIssues();renderEntries();}
function csvCell(value) {
  let str=safe(value);
  if (/^[=+\-@]/.test(str.trimStart()) || /^[\t\r\n]/.test(str)) str="'"+str;
  return '"'+str.replace(/"/g,'""')+'"';
}
function exportReport(kind) {
  if(!state.report)return;
  const cols=["line","timestamp","level","source","message","detail","format","application","pid","thread","clock_time","message_code","subsystem","message_codes","deployment_name","deployment_id","deployment_attempt_id","deployment_event","deployment_phase","deployment_subdeployments","deployment_exceptions","deployment_signals","deployment_unassigned_reason"];
  const data=kind==="json"?JSON.stringify(state.report,null,2):[cols.map(csvCell).join(","),...state.report.entries.map(e=>cols.map(c=>csvCell(Array.isArray(e[c])?e[c].join(";"):e[c])).join(","))].join("\r\n");
  const blob=new Blob([data],{type:kind==="json"?"application/json":"text/csv;charset=utf-8"});
  const url=URL.createObjectURL(blob),link=el("a");
  link.href=url;link.download="logsift-report."+kind;document.body.append(link);link.click();link.remove();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
}
$("analyze").addEventListener("click",()=>analyzeText($("log-input").value,"Pasted logs"));
$("demo").addEventListener("click",()=>loadDemo());
$("middleware-demo").addEventListener("click",()=>loadDemo("middleware.log"));
$("deployment-demo").addEventListener("click",()=>loadDemo("deployment-incidents.log"));
$("artifact-prev").addEventListener("click",()=>{state.artifactPage--;renderDeployments();});
$("artifact-next").addEventListener("click",()=>{state.artifactPage++;renderDeployments();});
$("attempt-prev").addEventListener("click",()=>{state.attemptPage--;renderDeployments();});
$("attempt-next").addEventListener("click",()=>{state.attemptPage++;renderDeployments();});
$("unassigned-filter").addEventListener("click",()=>filterDeployment("unassigned",null,"Unassigned deployment events"));
$("artifact-events").addEventListener("click",()=>{
  const a=state.report?.deployments.artifacts.find(a=>a.id===state.selectedArtifact);
  if(a)filterDeployment("artifact",a.id,"Deployment: "+a.name);
});
$("attempt-events").addEventListener("click",()=>{
  const a=state.report?.deployments.artifacts.find(a=>a.id===state.selectedArtifact);
  const attempt=a?.attempts.find(a=>a.id===state.selectedAttempt);
  if(attempt)filterDeployment("attempt",attempt.id,a.name+" · attempt "+attempt.number);
});
$("clear").addEventListener("click",clearReport);
$("file-input").addEventListener("change",e=>{const f=e.target.files[0];e.target.value="";openFile(f);});
const dropzone=$("dropzone");
for(const event of ["dragenter","dragover"])dropzone.addEventListener(event,e=>{e.preventDefault();dropzone.classList.add("drag");});
for(const event of ["dragleave","drop"])dropzone.addEventListener(event,e=>{e.preventDefault();dropzone.classList.remove("drag");});
dropzone.addEventListener("drop",e=>openFile(e.dataTransfer.files[0]));
$("search").addEventListener("input",()=>{state.page=0;renderEntries();});
$("level-filter").addEventListener("change",()=>{state.page=0;state.group=null;state.code=null;renderFilters();renderIssues();renderEntries();});
$("format-filter").addEventListener("change",()=>{state.page=0;state.group=null;state.code=null;renderFilters();renderIssues();renderEntries();});
$("remove-group").addEventListener("click",()=>{state.group=null;state.code=null;state.deploymentFilter=null;state.page=0;renderFilters();renderIssues();renderEntries();});
$("more-codes").addEventListener("click",()=>{state.allCodes=!state.allCodes;renderDiagnostics();});
$("more-issues").addEventListener("click",()=>{state.allIssues=!state.allIssues;renderIssues();});
$("prev").addEventListener("click",()=>{state.page--;renderEntries();});
$("next").addEventListener("click",()=>{state.page++;renderEntries();});
$("detail-close").addEventListener("click",()=>$("detail").close());
$("export-json").addEventListener("click",()=>exportReport("json"));
$("export-csv").addEventListener("click",()=>exportReport("csv"));
new ResizeObserver(drawTimeline).observe($("timeline"));
render();loadDemo();
