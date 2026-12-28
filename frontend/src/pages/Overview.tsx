import { AlertTriangle, ArrowRight, Bug, CheckCircle2, CircleDashed, Database, Download, Eye, Layers, Loader2, Play, ShieldAlert, ShieldCheck, XCircle } from 'lucide-react'
import { useCallback, useState } from 'react'
import { api, apiUrl } from '../api'
import { FindingDetail } from '../components/FindingDetail'
import { HBars, SeverityBar, TrendLine } from '../components/charts'
import { PageHeader } from '../components/Layout'
import { useScanGuard } from '../components/NoScan'
import { Callout, Card, Drawer, KindBadge, OriginBadge, PriorityPill, REACH_META, SeverityBadge, Stat, StateBadge, ago, fmtDate } from '../components/ui'
import { Link, useRouter } from '../router'
import { labelFor, useScan } from '../state'
import type { ScanStatus } from '../types'

export function OverviewPage() {
  const guard = useScanGuard()
  const { result, scans, scanId } = useScan()
  const { navigate } = useRouter()
  const [open, setOpen] = useState<string | null>(null)
  if (!result && !scanId) return <LandingPage />
  if (guard) return <><PageHeader title="Security posture" />{guard}</>
  const r = result!
  const s = r.summary
  const pol = r.policy
  const trend = scans.filter((x) => x.status === 'completed' && x.summary && x.source_name === r.scan.source_name)
    .map((x) => ({ t: x.created_at, v: x.summary!.vulnerabilities, note: `max priority ${Math.round(x.summary!.max_priority ?? 0)}` })).reverse()
  const verdictTone = pol.verdict === 'fail' ? 'text-bad' : pol.verdict === 'warn' ? 'text-warn' : 'text-ok'
  const VerdictIcon = pol.verdict === 'fail' ? XCircle : pol.verdict === 'warn' ? AlertTriangle : CheckCircle2
  const reachRows = Object.entries(s.reachability).sort((a, b) => (REACH_META[b[0]]?.rank ?? 0) - (REACH_META[a[0]]?.rank ?? 0))
  return (
    <div className="fade-in">
      <PageHeader
        title="Security posture"
        subtitle={<>{r.scan.source_name}
          {r.scan.source?.type === 'github' && <> @ <a className="link mono" href={r.scan.source.commit_url} target="_blank" rel="noopener noreferrer">{r.scan.source.resolved_ref} ({r.scan.source.commit.slice(0, 12)})</a></>}
          {' '}· scanned {fmtDate(r.scan.finished_at)} in {r.scan.duration_seconds}s · engine {r.scan.engine_version}</>}
        actions={<>
          <a className="btn-ghost" href={apiUrl(`/api/scans/${scanId}/export/html`)}><Download size={15} /> HTML report</a>
          <a className="btn-ghost" href={apiUrl(`/api/scans/${scanId}/export/json`)}><Download size={15} /> JSON</a>
          {r.review && <Link to="/agents" className={`chip ${r.review.verdict === 'approved' ? 'bg-ok/10 text-ok' : r.review.verdict === 'rejected' ? 'bg-bad/10 text-bad' : 'bg-warn/10 text-warn'}`} title="Independent Security Reviewer verdict">Reviewer: {r.review.verdict.replace(/_/g, ' ')}</Link>}
          <Link className="btn-primary" to="/findings">Explore findings</Link>
        </>}
      />

      {r.scan.status !== 'complete' && (
        <div className="mb-5">
          <Callout tone="warn" title="Partial result — some data could not be verified">
            {r.scan.fatal_error && <>{r.scan.fatal_error} </>}
            {s.unverified_packages > 0 && <>{s.unverified_packages} package(s) could not be checked against vulnerability data (shown as <b>Not verified</b>, never as clean). </>}
            {r.coverage.outcomes.some((o) => o.status !== 'parsed') && <>Some manifests were parsed partially or are unsupported — see coverage below.</>}
          </Callout>
        </div>
      )}

      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4 mb-4">
        <Stat label="Verified vulnerabilities" value={s.vulnerabilities} icon={<Bug size={16} />}
          hint={<>in {s.vulnerable_packages} package(s) · {s.known_exploited} known-exploited</>} tone={s.vulnerabilities ? 'text-sev-high' : 'text-ok'} />
        <Stat label="Suspicious signals" value={s.suspicious_signals} icon={<Eye size={16} />} hint="heuristic, needs review" />
        <Stat label="Dependencies" value={s.packages} icon={<Layers size={16} />} hint={<>{s.direct} direct · {s.transitive} transitive · {s.components} component(s)</>} />
        <Stat label="Not verified" value={s.unverified_packages} icon={<Database size={16} />} hint="no intelligence / no exact version" tone={s.unverified_packages ? 'text-warn' : 'text-ink-100'} />
        <div className="card card-pad">
          <div className="flex items-center justify-between"><span className="label">Security gate</span><ShieldCheck size={16} className="text-ink-400" /></div>
          <div className={`mt-2 text-3xl font-semibold uppercase flex items-center gap-2 ${verdictTone}`}><VerdictIcon size={26} /> {pol.verdict}</div>
          <div className="mt-1 text-xs text-ink-400">{pol.violations.length} violation(s) · {pol.warning_count} warning(s)</div>
        </div>
      </div>

      <div className="grid lg:grid-cols-3 gap-4 mb-4">
        <Card title="Verified vulnerabilities by severity" subtitle="Confirmed advisory matches only. Click a severity to filter." className="lg:col-span-2">
          <SeverityBar counts={s.severity} onPick={(k) => navigate(`/findings?kind=vulnerability&severity=${k}`)} />
          <div className="grid sm:grid-cols-3 gap-4 mt-6">
            <div>
              <div className="label mb-1">Confirmed vs. suspicious</div>
              <div className="text-sm text-ink-200"><b className="text-ink-100 tabular-nums">{s.verified_vulnerabilities}</b> confirmed advisory matches</div>
              <div className="text-sm text-ink-200"><b className="text-ink-100 tabular-nums">{s.suspicious_signals}</b> suspicious-package signals</div>
              <div className="text-sm text-ink-200"><b className="text-ink-100 tabular-nums">{s.integrity_signals + s.maintenance_signals}</b> integrity / maintenance</div>
              <div className="text-sm text-ink-200"><b className="text-ink-100 tabular-nums">{s.ci_findings + s.secret_findings + s.hygiene_findings}</b> CI, secret & hygiene</div>
            </div>
            <div>
              <div className="label mb-1">Fixability</div>
              <div className="text-sm text-ink-200"><b className="text-ink-100 tabular-nums">{s.fixable}</b> package(s) with a fix</div>
              <div className="text-sm text-ink-200"><b className="text-ok tabular-nums">{s.fix_verified}</b> fix verified clean by OSV</div>
              {s.provenance && <div className="text-sm text-ink-200 mt-1"><b className="text-ok tabular-nums">{s.provenance.verified}</b> with verified build provenance
                {(s.provenance.invalid + s.provenance.repo_mismatch) > 0 && <b className="text-bad"> · {s.provenance.invalid + s.provenance.repo_mismatch} failed</b>}</div>}
              <Link to="/remediation" className="link text-xs mt-1 inline-block">Remediation center →</Link>
            </div>
            <div>
              <div className="label mb-1">Reachability of vulnerabilities</div>
              {reachRows.map(([k, v]) => (
                <div key={k} className="text-sm text-ink-200 flex justify-between"><span>{REACH_META[k]?.label ?? k}</span><b className="tabular-nums text-ink-100">{v}</b></div>
              ))}
            </div>
          </div>
        </Card>
        <Card title="Exposure by ecosystem" subtitle="Packages with ≥1 verified vulnerability / total">
          <HBars rows={Object.entries(s.by_ecosystem).map(([eco, e]) => ({ label: eco, value: e.vulnerable, sub: `of ${e.packages}${e.unverified ? `, ${e.unverified} unverified` : ''}` }))} />
        </Card>
      </div>

      <div className="grid lg:grid-cols-3 gap-4 mb-4">
        <Card title="Top remediation priorities" subtitle="Ranked by explainable priority score" className="lg:col-span-2" pad={false}>
          <ul className="divide-y divide-ink-800">
            {s.top_priorities.map((t) => {
              const l = t.package_id ? labelFor(t.package_id) : null
              return (
                <li key={t.id}>
                  <button className="w-full text-left px-5 py-3 hover:bg-ink-800/60 flex items-center gap-3" onClick={() => setOpen(t.id)}>
                    <PriorityPill bucket={t.bucket} value={t.priority} />
                    <SeverityBadge s={t.severity} />
                    <span className="flex-1 min-w-0">
                      <span className="block text-sm text-ink-100 truncate">{t.title}</span>
                      <span className="block text-xs text-ink-400 mono">{l ? `${l.name}@${l.version ?? '?'}` : ''}</span>
                    </span>
                    <KindBadge k={t.kind} />
                    <StateBadge s={t.remediation} />
                  </button>
                </li>
              )
            })}
          </ul>
        </Card>
        <Card title="Vulnerability trend" subtitle={`Verified vulnerabilities across scans of ${r.scan.source_name}`}>
          <TrendLine points={trend} label="vulnerabilities" />
          <Link to="/history" className="link text-xs">Compare scans →</Link>
        </Card>
      </div>

      <div className="grid lg:grid-cols-2 gap-4">
        <Card title="Data freshness & provenance" subtitle="Where every fact came from">
          <table className="w-full text-sm">
            <thead><tr className="border-b border-ink-700"><th className="table-head py-1.5">Provider</th><th className="table-head">Status</th><th className="table-head text-right">Live</th><th className="table-head text-right">Cache</th><th className="table-head text-right">Stale/fixture</th><th className="table-head text-right">Unavailable</th></tr></thead>
            <tbody>
              {r.providers.map((p) => (
                <tr key={p.name} className="border-b border-ink-800">
                  <td className="py-1.5 text-ink-100" title={p.purpose}>{p.label}</td>
                  <td><span className={`chip ${p.status === 'ok' ? 'bg-ok/10 text-ok' : p.status === 'degraded' ? 'bg-warn/10 text-warn' : p.status === 'failed' ? 'bg-bad/10 text-bad' : 'bg-ink-700 text-ink-300'}`}>{p.status}</span></td>
                  <td className="text-right tabular-nums">{p.live_calls}</td><td className="text-right tabular-nums">{p.cache_hits}</td>
                  <td className="text-right tabular-nums">{p.stale_hits + p.fixture_hits}</td><td className={`text-right tabular-nums ${p.misses ? 'text-warn' : ''}`}>{p.misses}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="text-xs text-ink-400 mt-3 flex items-center gap-2 flex-wrap">
            OSV data from {fmtDate(s.data_freshness.oldest)} to {fmtDate(s.data_freshness.newest)} ({ago(s.data_freshness.newest)})
            {r.scan.offline && <OriginBadge o="fixture" />}
          </div>
        </Card>
        <Card title="Scanner coverage" subtitle={`${r.coverage.source_index.files_scanned} source file(s) analysed for reachability`}>
          <ul className="space-y-1.5 text-sm">
            {r.coverage.outcomes.map((o, i) => (
              <li key={i} className="flex items-start gap-2">
                {o.status === 'parsed' ? <CheckCircle2 size={15} className="text-ok mt-0.5 shrink-0" /> : o.status === 'partial' ? <AlertTriangle size={15} className="text-warn mt-0.5 shrink-0" /> : <ShieldAlert size={15} className="text-bad mt-0.5 shrink-0" />}
                <div className="min-w-0">
                  <span className="mono text-xs text-ink-100">{o.file}</span> <span className="text-xs text-ink-400">· {o.parser} · {o.status} · {o.packages} pkg</span>
                  {o.limitations.length > 0 && <div className="text-xs text-ink-400">{o.limitations[0]}</div>}
                </div>
              </li>
            ))}
          </ul>
          {r.coverage.input.rejected.length > 0 && (
            <div className="mt-3 text-xs text-warn">{r.coverage.input.rejected.length} unsafe archive entr{r.coverage.input.rejected.length > 1 ? 'ies were' : 'y was'} rejected (traversal/symlink/bomb protection).</div>
          )}
        </Card>
      </div>

      <Drawer open={!!open} onClose={() => setOpen(null)} title={<span className="text-sm text-ink-300">Finding detail</span>}>
        {open && <FindingDetail findingId={open} />}
      </Drawer>
    </div>
  )
}


function LandingPage() {
  const { setScanId, refreshScans, reloadResult } = useScan()
  const { navigate } = useRouter()
  const [repoUrl, setRepoUrl] = useState('')
  const [ref, setRef] = useState('')
  const [status, setStatus] = useState<ScanStatus | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const start = useCallback(async () => {
    if (!repoUrl.trim()) return
    setBusy(true)
    setError(null)
    setStatus(null)
    try {
      const created = await api.post<{ scan_id: string }>('/api/scans/github', { url: repoUrl.trim(), ref: ref.trim() || null, offline: false })
      const poll = async () => {
        try {
          const next = await api.get<ScanStatus>(`/api/scans/${created.scan_id}`)
          setStatus(next)
          if (next.status === 'queued' || next.status === 'running') window.setTimeout(poll, 700)
          else {
            setBusy(false)
            if (next.status === 'completed') {
              await refreshScans()
              setScanId(created.scan_id)
              reloadResult()
            }
          }
        } catch (e) {
          setError((e as Error).message)
          setBusy(false)
        }
      }
      await poll()
    } catch (e) {
      setError((e as Error).message)
      setBusy(false)
    }
  }, [repoUrl, ref, refreshScans, reloadResult, setScanId, status])

  const running = status?.status === 'queued' || status?.status === 'running'
  return (
    <div className="fade-in max-w-5xl mx-auto">
      <section className="relative overflow-hidden rounded-2xl border border-ink-700 bg-ink-850 px-6 py-12 md:px-12 md:py-16">
        <div className="absolute -right-24 -top-24 h-72 w-72 rounded-full bg-accent/10 blur-3xl" />
        <div className="relative max-w-3xl">
          <div className="chip bg-accent/10 text-accent mb-5">Start with a repository</div>
          <h1 className="text-3xl md:text-5xl font-semibold tracking-tight text-ink-100 leading-tight">See what is inside your software supply chain.</h1>
          <p className="mt-4 max-w-2xl text-base md:text-lg leading-7 text-ink-300">Paste a GitHub repository URL. Public repositories scan directly; private repositories can be scanned after GitHub authentication.</p>
          <form className="mt-8 grid gap-3" onSubmit={(e) => { e.preventDefault(); start() }}>
            <label className="grid gap-1.5"><span className="label">GitHub repository URL</span><input autoFocus className="input h-12 text-base" value={repoUrl} onChange={(e) => setRepoUrl(e.target.value)} placeholder="https://github.com/owner/repository" aria-label="GitHub repository URL" /></label>
            <div className="flex flex-col sm:flex-row gap-3 items-stretch sm:items-end"><label className="grid gap-1.5 flex-1"><span className="label">Branch, tag, or commit <span className="normal-case tracking-normal font-normal">(optional)</span></span><input className="input" value={ref} onChange={(e) => setRef(e.target.value)} placeholder="default branch" aria-label="Branch, tag, or commit" /></label><button type="submit" className="btn-primary h-10 px-5" disabled={busy || !repoUrl.trim()}>{running ? <Loader2 size={16} className="animate-spin" /> : <Play size={16} />} {running ? 'Scanning…' : 'Scan repository'}</button></div>
          </form>
          <p className="mt-3 text-xs text-ink-500">Public and authorized private github.com repositories.</p>
        </div>
      </section>

      {error && /authentication is required|private or organization|oauth access/i.test(error) ? (
        <div className="mt-4 flex flex-wrap items-center gap-3 rounded-lg border border-bad/30 bg-bad/5 px-4 py-3 text-sm text-bad">
          <span className="flex-1 min-w-64">{error}</span>
          <button type="button" className="btn-primary shrink-0" onClick={() => {
            sessionStorage.setItem('sentinel.pendingGithub', JSON.stringify({ url: repoUrl.trim(), ref: ref.trim() }))
            window.location.assign('/api/auth/github/start?next=/scan')
          }}>Login with GitHub</button>
        </div>
      ) : error ? <div className="mt-4 rounded-lg border border-bad/30 bg-bad/5 px-4 py-3 text-sm text-bad">{error}</div> : null}
      {status && <div className="mt-4 card card-pad"><div className="flex items-center justify-between gap-3"><div><div className="text-sm font-semibold text-ink-100">{status.source_name}</div><div className="text-xs text-ink-400 mt-1">{running ? 'Your repository is being analyzed safely.' : status.status === 'completed' ? 'Scan complete. Loading security posture…' : `Scan ${status.status}.`}</div></div><span className="text-sm tabular-nums text-accent">{Math.round(status.progress?.percent ?? (status.status === 'completed' ? 100 : 0))}%</span></div><div className="mt-3 h-2 rounded-full bg-ink-700 overflow-hidden"><div className="h-full bg-accent transition-all" style={{ width: `${status.progress?.percent ?? (status.status === 'completed' ? 100 : 0)}%` }} /></div><div className="mt-3 flex flex-wrap gap-x-4 gap-y-2 text-xs text-ink-400">{(status.progress?.stages || []).slice(0, 4).map((stage) => <span key={stage.key} className="inline-flex items-center gap-1.5">{stage.status === 'done' ? <CheckCircle2 size={13} className="text-ok" /> : stage.status === 'running' ? <Loader2 size={13} className="text-accent animate-spin" /> : <CircleDashed size={13} />}{stage.label}</span>)}</div></div>}

      <div className="grid md:grid-cols-3 gap-4 mt-5"><Feature title="Exact evidence" body="Every result is tied to the resolved commit, package version, file, and source." /><Feature title="Attack paths" body="See how a risky dependency reaches your application instead of treating every finding equally." /><Feature title="Actionable fixes" body="Get verified upgrade candidates, policy verdicts, and review-ready evidence." /></div>
      <div className="mt-6 flex flex-wrap items-center gap-4 text-sm"><button className="link inline-flex items-center gap-1" onClick={() => navigate('/scan')}>Open advanced scan workspace <ArrowRight size={14} /></button><button className="link inline-flex items-center gap-1" onClick={() => navigate('/docs')}>Read how SENTINEL-SC works <ArrowRight size={14} /></button></div>
    </div>
  )
}

function Feature({ title, body }: { title: string; body: string }) {
  return <div className="card card-pad"><div className="text-sm font-semibold text-ink-100">{title}</div><p className="text-xs leading-5 text-ink-400 mt-1.5">{body}</p></div>
}
