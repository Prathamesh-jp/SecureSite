import React, { useMemo, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { ShieldCheck, ShieldAlert, Globe2, LockKeyhole, Search, Activity, FileText, Clock3, CheckCircle2, AlertTriangle, XCircle, ArrowUpRight, ChevronRight, Menu, X, ExternalLink, Download, RefreshCw, Info, Zap, Server, Eye, CircleHelp } from 'lucide-react';
import './styles.css';

const demoResult = {
  url: 'https://example.com', scannedAt: new Date().toISOString(), score: 82,
  summary: { passed: 5, warnings: 2, failed: 1 },
  checks: [
    { id:'https', title:'HTTPS connection', status:'pass', detail:'The website is reachable over HTTPS.', fix:'Keep HTTPS enabled and renew the TLS certificate before it expires.', category:'Encryption' },
    { id:'tls', title:'TLS certificate', status:'pass', detail:'The HTTPS request completed without a certificate validation error.', fix:'Continue monitoring certificate validity and renew it on time.', category:'Encryption' },
    { id:'hsts', title:'Strict-Transport-Security', status:'warning', detail:'The HSTS response header was not detected.', fix:'Enable HSTS after confirming HTTPS works across the entire site. Start with a suitable max-age and review subdomain impact.', category:'Security headers' },
    { id:'csp', title:'Content-Security-Policy', status:'fail', detail:'A Content-Security-Policy header was not detected.', fix:'Create a policy that only allows scripts, styles, images and other resources from trusted origins. Test in report-only mode first.', category:'Security headers' },
    { id:'frame', title:'Clickjacking protection', status:'pass', detail:'X-Frame-Options or frame-ancestors protection was detected.', fix:'Keep the policy aligned with any legitimate embedding requirements.', category:'Security headers' },
    { id:'mime', title:'X-Content-Type-Options', status:'pass', detail:'The nosniff header was detected.', fix:'Keep X-Content-Type-Options: nosniff enabled.', category:'Security headers' },
    { id:'referrer', title:'Referrer-Policy', status:'pass', detail:'A Referrer-Policy header was detected.', fix:'Prefer a privacy-conscious policy such as strict-origin-when-cross-origin.', category:'Security headers' },
    { id:'server', title:'Server information disclosure', status:'warning', detail:'The response includes a Server header that may reveal platform information.', fix:'If possible, minimise version details in Server and related response headers. This is an information-disclosure reduction, not proof of a vulnerability.', category:'Information disclosure' },
    { id:'paths', title:'Common sensitive paths', status:'pass', detail:'The tested public paths did not return a successful response.', fix:'Keep backups, environment files and administrative exports outside the public web root.', category:'Exposure checks' }
  ]
};

const statusMeta = {
  pass: { label:'Passed', icon:CheckCircle2 }, warning:{ label:'Needs review', icon:AlertTriangle }, fail:{ label:'Issue found', icon:XCircle }, info:{ label:'Info', icon:Info }
};

function scoreLabel(score) { return score >= 90 ? 'Strong' : score >= 75 ? 'Good' : score >= 50 ? 'Fair' : 'Needs attention'; }
function safeHost(value) { try { return new URL(value).hostname; } catch { return value; } }

function App() {
  const [url, setUrl] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [activeTab, setActiveTab] = useState('all');
  const [mobileNav, setMobileNav] = useState(false);
  const [expanded, setExpanded] = useState({});
  const [history, setHistory] = useState([]);
  const [showAbout, setShowAbout] = useState(false);

  const filtered = useMemo(() => result?.checks.filter(c => activeTab === 'all' || c.status === activeTab) || [], [result, activeTab]);

  async function runScan(e) {
    e?.preventDefault();
    setError('');
    let normalized = url.trim();
    if (!normalized) { setError('Enter a website address to begin.'); return; }
    if (!authorized) { setError('Please confirm that you own this website or have permission to scan it.'); return; }
    if (!/^https?:\/\//i.test(normalized)) normalized = `https://${normalized}`;
    try {
      const parsed = new URL(normalized);
      if (!['http:', 'https:'].includes(parsed.protocol) || !parsed.hostname.includes('.')) throw new Error('Enter a valid public website address.');
      if (parsed.username || parsed.password) throw new Error('Website addresses must not contain login credentials.');
      normalized = parsed.origin;
    } catch (err) { setError(err.message || 'Enter a valid website address.'); return; }
    setBusy(true); setResult(null); setActiveTab('all'); setExpanded({});
    try {
      const response = await fetch('/.netlify/functions/scan', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({ url: normalized, authorizationConfirmed:authorized }) });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'The scan could not be completed.');
      setResult(data); setHistory(prev => [{url:data.url, score:data.score, at:data.scannedAt}, ...prev].slice(0,5));
    } catch (err) {
      setError(`${err.message} If you are previewing locally, deploy to Netlify or run with Netlify Dev so the serverless function is available.`);
    } finally { setBusy(false); }
  }

  function downloadReport() {
    if (!result) return;
    const lines = [
      'SECURESITE WEBSITE SECURITY REPORT', `Website: ${result.url}`, `Scanned: ${new Date(result.scannedAt).toLocaleString()}`,
      `Security score: ${result.score}/100 (${scoreLabel(result.score)})`, `Passed: ${result.summary.passed} | Warnings: ${result.summary.warnings} | Issues: ${result.summary.failed}`,'',
      ...result.checks.flatMap(c => [`[${c.status.toUpperCase()}] ${c.title}`, c.detail, `Recommendation: ${c.fix}`, '']) ,
      'Scope: Basic, non-intrusive checks of public HTTP responses only. This is not a penetration test or a guarantee that the website is secure.'
    ];
    const blob = new Blob([lines.join('\n')], {type:'text/plain'}); const href = URL.createObjectURL(blob); const a = document.createElement('a');
    a.href = href; a.download = `securesite-report-${safeHost(result.url)}.txt`; a.click(); URL.revokeObjectURL(href);
  }

  return <div className="app-shell">
    <aside className={`sidebar ${mobileNav ? 'sidebar-open' : ''}`}>
      <div className="brand"><div className="brand-mark"><ShieldCheck size={22}/></div><span>secure<span className="brand-light">site</span><small>WEBSITE SECURITY</small></span><button className="mobile-close" onClick={()=>setMobileNav(false)} aria-label="Close menu"><X/></button></div>
      <div className="workspace-label">WORKSPACE</div>
      <nav>
        <a className="nav-link active" href="#dashboard" onClick={()=>setMobileNav(false)}><Activity size={18}/> Overview</a>
        <a className="nav-link" href="#scanner" onClick={()=>setMobileNav(false)}><Search size={18}/> Website scanner</a>
        <a className="nav-link" href="#findings" onClick={()=>setMobileNav(false)}><ShieldAlert size={18}/> Findings <span className="nav-count">{result?.summary?.failed || 0}</span></a>
        <a className="nav-link" href="#history" onClick={()=>setMobileNav(false)}><Clock3 size={18}/> Scan history</a>
      </nav>
      <div className="sidebar-bottom"><div className="help-card"><div className="help-icon"><CircleHelp size={18}/></div><strong>Need a hand?</strong><p>Learn what each check means and how to improve your website.</p><button onClick={()=>setShowAbout(true)}>How it works <ArrowUpRight size={14}/></button></div><div className="sidebar-foot"><span className="online-dot"/> All systems operational</div></div>
    </aside>
    {mobileNav && <button className="scrim" onClick={()=>setMobileNav(false)} aria-label="Close navigation"/>}
    <main className="main-content" id="dashboard">
      <header className="topbar"><button className="menu-button" onClick={()=>setMobileNav(true)} aria-label="Open menu"><Menu/></button><div className="breadcrumb">Workspace <ChevronRight size={14}/> <strong>Overview</strong></div><div className="top-right"><span className="safe-pill"><span/> Safe scanning mode</span><div className="avatar">S</div></div></header>
      <div className="page-wrap">
        <section className="welcome-row"><div><div className="eyebrow">SECURITY CENTER <span className="eyebrow-line"/></div><h1>Website security,<br className="mobile-break"/> made <span>simple.</span></h1><p className="welcome-copy">Understand your website's security posture with clear checks and practical recommendations.</p></div><div className="welcome-art"><div className="art-orbit orbit-one"/><div className="art-orbit orbit-two"/><div className="art-shield"><ShieldCheck size={54}/></div><div className="art-chip chip-top"><LockKeyhole size={15}/> HTTPS</div><div className="art-chip chip-bottom"><Activity size={15}/> Monitor</div></div></section>
        <section className="scan-card" id="scanner"><div className="scan-card-head"><div className="scan-icon"><Globe2 size={21}/></div><div><h2>Run a website security check</h2><p>Enter a public website URL you own or are authorised to assess.</p></div><span className="quick-tag"><Zap size={13}/> QUICK SCAN</span></div><form className="scan-form" onSubmit={runScan}><div className="url-field"><Globe2 size={18}/><input value={url} onChange={e=>setUrl(e.target.value)} placeholder="https://yourbusiness.com" aria-label="Website URL" disabled={busy}/><span className="https-label"><LockKeyhole size={12}/> URL</span></div><button className="scan-button" disabled={busy || !authorized}>{busy ? <><span className="spinner"/> Scanning...</> : <><Search size={17}/> Scan website</>}</button></form>{error && <div className="error-message"><AlertTriangle size={16}/>{error}</div>}<label className="permission-check"><input type="checkbox" checked={authorized} onChange={e=>setAuthorized(e.target.checked)} disabled={busy}/><span>I own this website or have explicit permission to scan it.</span></label><div className="scan-note"><LockKeyhole size={13}/> Non-intrusive public checks only <span>·</span> No passwords required</div></section>
        {busy && <section className="progress-card"><div className="progress-top"><div><strong>Checking website configuration</strong><p>Reviewing public response and security headers...</p></div><span className="pulse-dot"/></div><div className="progress-track"><div className="progress-fill"/></div><div className="progress-steps"><span className="step-current">Connecting securely</span><span>Reviewing headers</span><span>Preparing report</span></div></section>}
        <section className="metrics-grid" aria-label="Security overview"><div className="metric-card"><div className="metric-top"><span>WEBSITES SCANNED</span><div className="metric-icon blue"><Globe2 size={17}/></div></div><div className="metric-value">{history.length}<small> this session</small></div><div className="metric-foot">Your recent scan activity</div></div><div className="metric-card"><div className="metric-top"><span>SECURITY SCORE</span><div className="metric-icon green"><ShieldCheck size={17}/></div></div><div className="metric-value">{result ? `${result.score}` : '—'}<small>{result ? '/ 100' : ' awaiting scan'}</small></div><div className="metric-foot">{result ? scoreLabel(result.score) : 'Run a scan to get your score'}</div></div><div className="metric-card"><div className="metric-top"><span>ISSUES TO REVIEW</span><div className="metric-icon orange"><AlertTriangle size={17}/></div></div><div className="metric-value">{result ? result.summary.warnings + result.summary.failed : '—'}</div><div className="metric-foot">{result ? 'Warnings and detected issues' : 'No scan results yet'}</div></div></section>
        <section className="results-section" id="findings"><div className="section-heading"><div><div className="eyebrow">LATEST ASSESSMENT</div><h2>Security report</h2><p>{result ? <>{result.url} <span className="report-date">· {new Date(result.scannedAt).toLocaleString()}</span></> : 'Your scan results and recommended actions will appear here.'}</p></div>{result && <button className="outline-button" onClick={downloadReport}><Download size={16}/> Export report</button>}</div>
          {result ? <><div className="report-overview"><div className="score-panel"><div className="score-ring" style={{'--score':`${result.score * 3.6}deg`}}><div><strong>{result.score}</strong><span>/ 100</span></div></div><div><span className="score-kicker">OVERALL SECURITY SCORE</span><h3>{scoreLabel(result.score)}</h3><p>Based on the checks completed below.</p></div></div><div className="summary-stats"><div><span className="stat-dot passed"/><strong>{result.summary.passed}</strong><small>Passed</small></div><div><span className="stat-dot warning"/><strong>{result.summary.warnings}</strong><small>Warnings</small></div><div><span className="stat-dot failed"/><strong>{result.summary.failed}</strong><small>Issues</small></div></div></div>
          <div className="findings-head"><div><h3>Check results</h3><p>Review each item and follow its recommended action.</p></div><div className="filter-tabs">{['all','fail','warning','pass'].map(t=><button key={t} className={activeTab===t?'selected':''} onClick={()=>setActiveTab(t)}>{t==='all'?'All':statusMeta[t].label}</button>)}</div></div>
          <div className="finding-list">{filtered.map((c,i)=>{const Icon=statusMeta[c.status].icon; return <article className="finding" key={c.id}><div className={`finding-status ${c.status}`}><Icon size={18}/></div><div className="finding-main"><div className="finding-title-row"><h4>{c.title}</h4><span className={`status-label ${c.status}`}>{statusMeta[c.status].label}</span></div><p>{c.detail}</p>{expanded[c.id] && <div className="recommendation"><strong>Recommended action</strong><p>{c.fix}</p></div>}</div><button className="expand-button" onClick={()=>setExpanded(v=>({...v,[c.id]:!v[c.id]}))}>{expanded[c.id]?'Close':'Details'} <ChevronRight size={15} className={expanded[c.id]?'rotated':''}/></button></article>})}{filtered.length===0 && <div className="empty-filter">No checks in this category.</div>}</div>
          </> : <div className="empty-report"><div className="empty-graphic"><div><ShieldCheck size={38}/></div><span className="spark spark-a"/><span className="spark spark-b"/></div><h3>Your security insights start here</h3><p>Run your first scan to see your security score, check results and clear next steps.</p><button className="text-button" onClick={()=>document.getElementById('scanner')?.scrollIntoView({behavior:'smooth'})}>Start your first scan <ArrowUpRight size={15}/></button></div>}
        </section>
        <section className="bottom-grid" id="history"><div className="info-panel"><div className="panel-icon"><Server size={18}/></div><div><h3>What does SecureSite check?</h3><p>HTTPS and certificate connectivity, common security headers, server information disclosure and a small set of common sensitive paths.</p><button onClick={()=>setShowAbout(true)}>Explore scan scope <ArrowUpRight size={14}/></button></div></div><div className="history-panel"><div className="history-head"><h3>Recent scans</h3><span>THIS SESSION</span></div>{history.length ? history.map((h,i)=><div className="history-row" key={h.at+i}><div className="history-globe"><Globe2 size={16}/></div><div className="history-site"><strong>{safeHost(h.url)}</strong><small>{new Date(h.at).toLocaleTimeString()}</small></div><span className="history-score">{h.score}/100</span></div>) : <div className="history-empty"><Clock3 size={17}/> Your recent scans will show here.</div>}</div></section>
        <footer className="footer"><span>© 2027 SecureSite. Built for safer small-business websites.</span><span><LockKeyhole size={12}/> Privacy-conscious by design</span></footer>
      </div>
    </main>
    {showAbout && <div className="modal-backdrop" onClick={()=>setShowAbout(false)}><div className="modal" onClick={e=>e.stopPropagation()}><button className="modal-close" onClick={()=>setShowAbout(false)}><X size={19}/></button><div className="modal-mark"><ShieldCheck size={25}/></div><h2>How SecureSite works</h2><p>SecureSite performs a limited set of non-intrusive checks against the public HTTP(S) responses of a website.</p><ul><li><strong>HTTPS & TLS:</strong> Checks whether an HTTPS request succeeds with normal certificate validation.</li><li><strong>Security headers:</strong> Reviews common browser security response headers.</li><li><strong>Information disclosure:</strong> Notes server-identifying response headers.</li><li><strong>Common paths:</strong> Requests a small list of common sensitive file paths and flags successful responses.</li></ul><div className="modal-warning"><AlertTriangle size={17}/><span>Only scan websites you own or have explicit permission to assess. This tool is not a penetration test, does not scan ports, and cannot guarantee that a website is secure.</span></div><button className="modal-done" onClick={()=>setShowAbout(false)}>Got it</button></div></div>}
  </div>;
}

createRoot(document.getElementById('root')).render(<React.StrictMode><App/></React.StrictMode>);
