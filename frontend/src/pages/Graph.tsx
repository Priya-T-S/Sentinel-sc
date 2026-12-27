import { BadgeCheck, Crosshair, FileCode2, Flame, LocateFixed, Map as MapIcon, Maximize2, Minus, MousePointerClick, Orbit, Plus, Rows3, Search, ShieldX, TriangleAlert, Waypoints } from 'lucide-react'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { LocationsExplorer } from '../components/CodeView'
import { FindingDetail } from '../components/FindingDetail'
import { PageHeader } from '../components/Layout'
import { useScanGuard } from '../components/NoScan'
import { NODE_H, NODE_W, edgePath, layeredLayout, radialLayout, riskFlow, type Layout } from '../components/graphLayout'
import { Callout, Card, Drawer, ErrorState, FixConfBadge, KindBadge, Loading, PathView, PriorityPill, REACH_META, ReachBadge, SEV_STYLE, SeverityBadge, StateBadge, fmtDate } from '../components/ui'
import { useApi } from '../hooks'
import { Link, useRouter } from '../router'
import { labelFor, useScan } from '../state'
import type { Finding, GraphEdge, GraphNode, PackageInfo, Plan } from '../types'

const SEV_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0, unknown: 0 }
type ColorMode = 'severity' | 'priority' | 'reachability' | 'ecosystem' | 'provenance'

// Categorical slots from the validated data-viz palette (dark steps), fixed order - never cycled.
const ECO_COLOR: Record<string, string> = { npm: '#3987e5', PyPI: '#d95926', Go: '#199e70', 'crates.io': '#c98500', Maven: '#d55181', NuGet: '#9085e9', SBOM: '#008300' }
const BUCKET_COLOR: Record<string, string> = { P1: '#f43f5e', P2: '#fb923c', P3: '#facc15', P4: '#64748b' }
const REACH_COLOR: Record<string, string> = { symbol_call: '#f43f5e', imported: '#fb923c', transitive_imported: '#facc15', unknown: '#94a3b8', transitive: '#60a5fa', declared_not_imported: '#34d399' }
const PROV_COLOR: Record<string, string> = { verified: '#34d399', invalid: '#f43f5e', repo_mismatch: '#fb923c', absent: '#64748b', unsupported: '#94a3b8', unavailable: '#94a3b8' }

function nodeColor(n: GraphNode, mode: ColorMode): string | null {
  if (n.type === 'root') return '#38bdf8'
  switch (mode) {
    case 'severity': return n.vulnerability_count && n.max_severity ? SEV_STYLE[n.max_severity]?.hex ?? null : n.signal_count ? '#e879f9' : null
    case 'priority': return n.priority_bucket && BUCKET_COLOR[n.priority_bucket] ? BUCKET_COLOR[n.priority_bucket] : null
    case 'reachability': return n.reach ? REACH_COLOR[n.reach] ?? null : null
    case 'ecosystem': return ECO_COLOR[n.ecosystem] ?? '#94a3b8'
    case 'provenance': return n.provenance ? PROV_COLOR[n.provenance] ?? null : null
  }
}

const LEGEND: Record<ColorMode, [string, string][]> = {
  severity: [['critical', SEV_STYLE.critical.hex], ['high', SEV_STYLE.high.hex], ['medium', SEV_STYLE.medium.hex], ['low', SEV_STYLE.low.hex], ['signal only', '#e879f9']],
  priority: Object.entries(BUCKET_COLOR),
  reachability: Object.entries(REACH_COLOR).map(([k, v]) => [REACH_META[k]?.label ?? k, v]),
  ecosystem: Object.entries(ECO_COLOR),
  provenance: [['verified', PROV_COLOR.verified], ['failed', PROV_COLOR.invalid], ['repo mismatch', PROV_COLOR.repo_mismatch], ['none published', PROV_COLOR.absent]],
}

const reducedMotion = typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches

export function GraphPage() {
  const guard = useScanGuard()
  const { scanId, result } = useScan()
  const { search } = useRouter()
  const [mode, setMode] = useState<'risky' | 'full'>('risky')
  const [layoutKind, setLayoutKind] = useState<'layered' | 'radial'>('layered')
  const [colorMode, setColorMode] = useState<ColorMode>('severity')
  const [minSev, setMinSev] = useState('any')
  const [eco, setEco] = useState('')
  const [maxDepth, setMaxDepth] = useState(12)
  const [ftype, setFtype] = useState<'all' | 'vuln' | 'signal'>('all')
  const [particles, setParticles] = useState(!reducedMotion)
  const [showMini, setShowMini] = useState(true)
  const [selected, setSelected] = useState<string | null>(search.get('node'))
  const [finding, setFinding] = useState<string | null>(null)
  const [hover, setHover] = useState<{ n: GraphNode; x: number; y: number } | null>(null)
  const [query, setQuery] = useState('')
  const { data, loading, error, reload } = useApi<{ nodes: GraphNode[]; edges: GraphEdge[]; total_nodes: number }>(scanId ? `/api/scans/${scanId}/graph?mode=${mode}` : null)

  const filtered = useMemo(() => {
    if (!data) return null
    const keep = new Set<string>()
    const byId = new Map(data.nodes.map((n) => [n.id, n]))
    const passes = (n: GraphNode) => {
      if (n.type === 'root') return true
      if (eco && n.ecosystem !== eco) return false
      if ((n.depth ?? 99) > maxDepth) return false
      if (minSev !== 'any' && (SEV_RANK[n.max_severity || ''] ?? -1) < SEV_RANK[minSev]) return false
      if (ftype === 'vuln' && !n.vulnerability_count) return false
      if (ftype === 'signal' && !n.signal_count) return false
      return true
    }
    const parents = new Map<string, string[]>()
    for (const e of data.edges) { if (!parents.has(e.to)) parents.set(e.to, []); parents.get(e.to)!.push(e.from) }
    const filterActive = minSev !== 'any' || ftype !== 'all'
    for (const n of data.nodes) {
      if (!passes(n)) continue
      if (filterActive && n.type !== 'root') {
        const stack = [n.id]
        while (stack.length) { const id = stack.pop()!; if (keep.has(id)) continue; keep.add(id); for (const p of parents.get(id) || []) if (byId.get(p) && (byId.get(p)!.depth ?? 0) <= maxDepth) stack.push(p) }
      } else keep.add(n.id)
    }
    if (filterActive) for (const n of data.nodes) if (n.type === 'root' && !data.edges.some((e) => e.from === n.id && keep.has(e.to))) keep.delete(n.id)
    return { nodes: data.nodes.filter((n) => keep.has(n.id)), edges: data.edges.filter((e) => keep.has(e.from) && keep.has(e.to)) }
  }, [data, eco, maxDepth, minSev, ftype])

  const lay: Layout | null = useMemo(() => (filtered ? (layoutKind === 'radial' ? radialLayout : layeredLayout)(filtered.nodes, filtered.edges) : null), [filtered, layoutKind])
  const flow = useMemo(() => (filtered ? riskFlow(filtered.nodes, filtered.edges) : new Map<string, number>()), [filtered])
  const byId = useMemo(() => new Map((filtered?.nodes || []).map((n) => [n.id, n])), [filtered])

  // every path from the application to the selected node
  const hot = useMemo(() => {
    const nodes = new Set<string>(), edges = new Set<string>()
    if (!selected || !filtered) return { nodes, edges }
    const parents = new Map<string, string[]>()
    for (const e of filtered.edges) { if (!parents.has(e.to)) parents.set(e.to, []); parents.get(e.to)!.push(e.from) }
    const stack = [selected]
    while (stack.length) {
      const id = stack.pop()!
      if (nodes.has(id)) continue
      nodes.add(id)
      for (const p of parents.get(id) || []) { edges.add(`${p}>${id}`); stack.push(p) }
    }
    return { nodes, edges }
  }, [selected, filtered])

  // pan & zoom
  const [view, setView] = useState({ x: 0, y: 0, k: 1 })
  const drag = useRef<{ sx: number; sy: number; vx: number; vy: number; moved: boolean } | null>(null)
  const boxRef = useRef<HTMLDivElement>(null)
  const fit = useCallback(() => {
    if (!lay || !boxRef.current) return
    const r = boxRef.current.getBoundingClientRect()
    const k = Math.min(1.2, Math.max(0.2, Math.min(r.width / lay.width, r.height / lay.height)))
    setView({ k, x: (r.width - lay.width * k) / 2, y: Math.max(0, (r.height - lay.height * k) / 2) })
  }, [lay])
  const centerOn = useCallback((id: string, zoom = 1) => {
    const p = lay?.pos.get(id)
    if (!p || !boxRef.current) return
    const r = boxRef.current.getBoundingClientRect()
    setView({ k: zoom, x: r.width / 2 - (p.x + NODE_W / 2) * zoom, y: r.height / 2 - (p.y + NODE_H / 2) * zoom })
  }, [lay])
  useEffect(() => {
    fit()
    if (selected && lay?.pos.has(selected)) setTimeout(() => centerOn(selected, 0.9), 0)
  }, [lay]) // eslint-disable-line react-hooks/exhaustive-deps

  // follow ?node= changes while already on this page (command palette, links from other views)
  const wanted = search.get('node')
  useEffect(() => {
    if (!wanted || wanted === selected) return
    setSelected(wanted)
    if (lay?.pos.has(wanted)) setTimeout(() => centerOn(wanted, 1), 0)
    setTimeout(() => document.getElementById('where-panel')?.scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth', block: 'nearest' }), 200)
  }, [wanted]) // eslint-disable-line react-hooks/exhaustive-deps

  const select = (id: string | null) => {
    setSelected(id)
    if (id) setTimeout(() => document.getElementById('where-panel')?.scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth', block: 'nearest' }), 150)
  }
  const jump = () => {
    const ql = query.trim().toLowerCase()
    if (!ql || !filtered) return
    const hit = filtered.nodes.find((n) => n.name?.toLowerCase() === ql) || filtered.nodes.find((n) => n.name?.toLowerCase().includes(ql))
    if (hit) { select(hit.id); centerOn(hit.id, 1) }
  }

  // selected package details (shared by side panel and the code panel below)
  const isPkg = !!selected && !selected.startsWith('root:')
  const pkg = useApi<{ package: PackageInfo; findings: Finding[]; plan: Plan | null; paths: string[][] }>(
    isPkg && scanId ? `/api/scans/${scanId}/package?id=${encodeURIComponent(selected!)}` : null)

  if (guard) return <><PageHeader title="Dependency attack graph" />{guard}</>
  const ecos = Object.keys(result!.stats.by_ecosystem)
  const box = boxRef.current?.getBoundingClientRect()
  return (
    <div className="fade-in">
      <PageHeader title="Dependency attack graph"
        subtitle="Every edge comes from a parsed manifest or lockfile. Hover a package for where it lives; click it to light up every path from your application and see the exact lines below."
        actions={<span className="text-xs text-ink-400 flex items-center gap-1.5"><MousePointerClick size={14} /> hover = details · click = paths + code</span>} />

      <div className="card px-4 py-3 mb-3 flex flex-wrap items-end gap-3 text-sm">
        <label className="grid gap-1"><span className="label">View</span>
          <select className="input py-1.5" value={mode} onChange={(e) => setMode(e.target.value as 'risky' | 'full')}>
            <option value="risky">Risk paths + direct deps</option><option value="full">Full graph</option></select></label>
        <div className="grid gap-1"><span className="label">Layout</span>
          <div className="flex rounded-lg border border-ink-700 overflow-hidden" role="group" aria-label="Layout">
            {([['layered', Rows3, 'Layered'], ['radial', Orbit, 'Radial']] as const).map(([k, Icon, l]) => (
              <button key={k} onClick={() => setLayoutKind(k)} aria-pressed={layoutKind === k}
                className={`px-2.5 py-1.5 flex items-center gap-1.5 ${layoutKind === k ? 'bg-accent/15 text-accent' : 'text-ink-300 hover:bg-ink-800'}`}><Icon size={14} />{l}</button>))}
          </div></div>
        <label className="grid gap-1"><span className="label">Color by</span>
          <select className="input py-1.5" value={colorMode} onChange={(e) => setColorMode(e.target.value as ColorMode)}>
            <option value="severity">Severity</option><option value="priority">Fix priority</option><option value="reachability">Reachability</option>
            <option value="ecosystem">Ecosystem</option><option value="provenance">Build provenance</option></select></label>
        <label className="grid gap-1"><span className="label">Min severity</span>
          <select className="input py-1.5" value={minSev} onChange={(e) => setMinSev(e.target.value)}>
            <option value="any">Any</option><option value="low">Low+</option><option value="medium">Medium+</option><option value="high">High+</option><option value="critical">Critical</option></select></label>
        <label className="grid gap-1"><span className="label">Finding type</span>
          <select className="input py-1.5" value={ftype} onChange={(e) => setFtype(e.target.value as 'all' | 'vuln' | 'signal')}>
            <option value="all">All packages</option><option value="vuln">With vulnerabilities</option><option value="signal">With signals</option></select></label>
        <label className="grid gap-1"><span className="label">Ecosystem</span>
          <select className="input py-1.5" value={eco} onChange={(e) => setEco(e.target.value)}><option value="">All</option>{ecos.map((x) => <option key={x}>{x}</option>)}</select></label>
        <label className="grid gap-1"><span className="label">Max depth: {maxDepth}</span>
          <input type="range" min={1} max={12} value={maxDepth} onChange={(e) => setMaxDepth(+e.target.value)} className="accent-sky-400 w-28" /></label>
        <form className="grid gap-1" onSubmit={(e) => { e.preventDefault(); jump() }}><span className="label">Find package</span>
          <span className="relative"><Search size={14} className="absolute left-2.5 top-2.5 text-ink-400" />
            <input className="input py-1.5 pl-8 w-44" placeholder="e.g. qs, lodash" value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Find package on graph" list="graph-node-names" /></span>
          <datalist id="graph-node-names">{filtered?.nodes.filter((n) => n.type === 'package').slice(0, 300).map((n) => <option key={n.id} value={n.name} />)}</datalist>
        </form>
        <div className="flex-1" />
        <div className="flex items-center gap-3 text-xs text-ink-300">
          <label className="flex items-center gap-1.5 cursor-pointer"><input type="checkbox" className="accent-sky-400" checked={particles} onChange={(e) => setParticles(e.target.checked)} />Animate attack paths</label>
          <label className="flex items-center gap-1.5 cursor-pointer"><input type="checkbox" className="accent-sky-400" checked={showMini} onChange={(e) => setShowMini(e.target.checked)} />Minimap</label>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-ink-400 mb-2 px-1" aria-label="Legend">
        {LEGEND[colorMode].map(([l, c]) => <span key={l} className="flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm" style={{ background: c }} />{l}</span>)}
        <span className="flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm border border-dashed border-ink-400" />transitive</span>
        <span className="flex items-center gap-1"><Flame size={12} className="text-sev-critical" />vulnerable call in your code</span>
        <span className="flex items-center gap-1"><BadgeCheck size={12} className="text-ok" />verified provenance</span>
        <span className="flex items-center gap-1"><TriangleAlert size={12} className="text-warn" />install script</span>
        <span className="flex items-center gap-1"><Waypoints size={12} />edge width = risky packages behind it</span>
      </div>

      {loading && <Loading label="Building graph" />}
      {error && <ErrorState message={error} onRetry={reload} />}
      {lay && filtered && (
        <div className="grid xl:grid-cols-[1fr_380px] gap-3">
          <div ref={boxRef} className="card relative overflow-hidden h-[640px] select-none bg-[radial-gradient(circle_at_1px_1px,#1e293b_1px,transparent_0)] [background-size:22px_22px] cursor-grab active:cursor-grabbing"
            onWheel={(e) => {
              const r = e.currentTarget.getBoundingClientRect()
              const mx = e.clientX - r.left, my = e.clientY - r.top
              const k = Math.min(2.5, Math.max(0.12, view.k * (e.deltaY < 0 ? 1.12 : 0.89)))
              setView({ k, x: mx - ((mx - view.x) * k) / view.k, y: my - ((my - view.y) * k) / view.k })
            }}
            onMouseDown={(e) => { drag.current = { sx: e.clientX, sy: e.clientY, vx: view.x, vy: view.y, moved: false } }}
            onMouseMove={(e) => {
              if (!drag.current) return
              if (Math.abs(e.clientX - drag.current.sx) + Math.abs(e.clientY - drag.current.sy) > 3) drag.current.moved = true
              setView({ ...view, x: drag.current.vx + e.clientX - drag.current.sx, y: drag.current.vy + e.clientY - drag.current.sy })
              setHover(null)
            }}
            onMouseUp={() => { drag.current = null }} onMouseLeave={() => { drag.current = null; setHover(null) }}>
            {filtered.nodes.length <= 1 ? (
              <div className="absolute inset-0 flex items-center justify-center text-sm text-ink-400">No packages match these filters.</div>
            ) : (
              <svg className="w-full h-full" role="img" aria-label={`Dependency graph with ${filtered.nodes.length} nodes`}>
                <defs>
                  <filter id="glow" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="4" result="b" /><feMerge><feMergeNode in="b" /><feMergeNode in="SourceGraphic" /></feMerge></filter>
                </defs>
                <g transform={`translate(${view.x},${view.y}) scale(${view.k})`}>
                  {lay.kind === 'radial' && lay.cx != null && (lay.rings || []).map((r, l) => (
                    <g key={l}>
                      <circle cx={lay.cx} cy={lay.cy} r={r} fill="none" stroke="#1e293b" strokeDasharray="2 6" />
                      <text x={(lay.cx || 0) + 6} y={(lay.cy || 0) - r - 6} fontSize={11} fill="#475569">{l === 0 ? 'direct dependencies' : `depth ${l + 1}`}</text>
                    </g>
                  ))}
                  {filtered.edges.map((e) => {
                    const a = lay.pos.get(e.from), b = lay.pos.get(e.to)
                    if (!a || !b) return null
                    const d = edgePath(a, b, lay.kind)
                    const isHot = hot.edges.has(`${e.from}>${e.to}`)
                    const w = 1 + Math.min(4, Math.log2(1 + (flow.get(e.to) || 0)))
                    return (
                      <g key={`${e.from}>${e.to}`}>
                        <path d={d} fill="none" className={isHot ? 'edge-hot' : ''}
                          stroke={isHot ? '#f43f5e' : (flow.get(e.to) || 0) > 0 ? '#3b4a61' : '#222c3c'} strokeWidth={isHot ? w + 1 : w}
                          strokeDasharray={!isHot && e.relation === 'unknown-path' ? '3 4' : undefined} opacity={selected && !isHot ? 0.25 : 0.95} />
                        {isHot && particles && !reducedMotion && (
                          <circle r={3} fill="#fda4af" filter="url(#glow)"><animateMotion dur="1.8s" repeatCount="indefinite" path={d} /></circle>
                        )}
                      </g>
                    )
                  })}
                  {filtered.nodes.map((n) => {
                    const p = lay.pos.get(n.id)
                    if (!p) return null
                    const color = nodeColor(n, colorMode)
                    const isSel = selected === n.id
                    const dim = selected && !hot.nodes.has(n.id)
                    const isRoot = n.type === 'root'
                    const bubble = (n.vulnerability_count || 0) || (n.signal_count || 0)
                    return (
                      <g key={n.id} transform={`translate(${p.x},${p.y})`} opacity={dim ? 0.28 : 1} className="cursor-pointer"
                        onMouseEnter={(ev) => { const r = boxRef.current!.getBoundingClientRect(); setHover({ n, x: ev.clientX - r.left, y: ev.clientY - r.top }) }}
                        onMouseMove={(ev) => { if (drag.current) return; const r = boxRef.current!.getBoundingClientRect(); setHover({ n, x: ev.clientX - r.left, y: ev.clientY - r.top }) }}
                        onMouseLeave={() => setHover(null)}
                        onClick={(ev) => { ev.stopPropagation(); if (drag.current?.moved) return; select(n.id === selected ? null : n.id) }}
                        tabIndex={0} role="button"
                        aria-label={`${n.name}${n.version ? '@' + n.version : ''}${n.top_issue ? `, top issue ${n.top_issue.id}` : ''}${n.file ? `, in ${n.file}${n.line ? ' line ' + n.line : ''}` : ''}`}
                        onFocus={() => setHover({ n, x: (p.x + NODE_W) * view.k + view.x, y: p.y * view.k + view.y })}
                        onBlur={() => setHover(null)}
                        onKeyDown={(ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); select(n.id) } }}>
                        {(isSel || n.has_call_site) && color && (
                          <rect x={-4} y={-4} width={NODE_W + 8} height={NODE_H + 8} rx={11} fill="none" stroke={color} strokeWidth={isSel ? 2 : 1}
                            opacity={isSel ? 1 : 0.55} className={isSel ? 'node-pulse' : ''} filter={n.has_call_site ? 'url(#glow)' : undefined} />
                        )}
                        <rect width={NODE_W} height={NODE_H} rx={8} fill={isRoot ? '#0c2a3a' : '#121a28'}
                          stroke={isSel ? '#e2e8f0' : color ?? '#334155'} strokeWidth={isSel ? 2 : color ? 1.5 : 1}
                          strokeDasharray={n.type === 'package' && !n.direct ? '4 3' : undefined} />
                        {color && <rect x={0} y={0} width={5} height={NODE_H} rx={2.5} fill={color} />}
                        <text x={13} y={16} fontSize={12} fill="#e2e8f0" fontWeight={600} className="pointer-events-none">{(n.name || '').slice(0, 20)}</text>
                        <text x={13} y={30} fontSize={10} fill="#94a3b8" className="pointer-events-none mono">
                          {isRoot ? `${n.ecosystem} component` : `${n.version ?? '?'}${n.scope && n.scope !== 'runtime' ? ` · ${n.scope}` : ''}`}
                        </text>
                        {/* badges */}
                        <g transform={`translate(${NODE_W - 50},5)`} className="pointer-events-none">
                          {n.has_call_site && <g transform="translate(0,0)"><circle cx={7} cy={7} r={7} fill="#3f0d18" /><Flame x={1} y={1} width={12} height={12} color="#f43f5e" /></g>}
                          {n.provenance === 'verified' && <g transform="translate(0,15)"><BadgeCheck x={1} y={0} width={12} height={12} color="#34d399" /></g>}
                          {(n.provenance === 'invalid' || n.provenance === 'repo_mismatch') && <g transform="translate(0,15)"><ShieldX x={1} y={0} width={12} height={12} color="#f43f5e" /></g>}
                          {n.install_script && <g transform="translate(15,15)"><TriangleAlert x={0} y={0} width={12} height={12} color="#fbbf24" /></g>}
                        </g>
                        {bubble > 0 && (
                          <g transform={`translate(${NODE_W - 26},6)`} className="pointer-events-none">
                            <rect width={21} height={17} rx={8.5} fill={n.vulnerability_count ? (color ?? '#fb923c') : 'none'} stroke={n.vulnerability_count ? 'none' : '#e879f9'} />
                            <text x={10.5} y={12.5} fontSize={10} fontWeight={700} textAnchor="middle" fill={n.vulnerability_count ? '#0b0f17' : '#e879f9'}>{bubble}</text>
                          </g>
                        )}
                        {n.vuln_status === 'unverified' && <text x={NODE_W - 8} y={33} fontSize={10} textAnchor="end" fill="#fbbf24" className="pointer-events-none">?</text>}
                      </g>
                    )
                  })}
                </g>
              </svg>
            )}

            {hover && <HoverCard h={hover} box={box} />}

            <div className="absolute right-3 top-3 flex flex-col gap-1">
              <button className="btn-ghost p-1.5 bg-ink-850" aria-label="Zoom in" onClick={() => setView({ ...view, k: Math.min(2.5, view.k * 1.2) })}><Plus size={15} /></button>
              <button className="btn-ghost p-1.5 bg-ink-850" aria-label="Zoom out" onClick={() => setView({ ...view, k: Math.max(0.12, view.k / 1.2) })}><Minus size={15} /></button>
              <button className="btn-ghost p-1.5 bg-ink-850" aria-label="Fit to screen" onClick={fit}><Maximize2 size={15} /></button>
              {selected && <button className="btn-ghost p-1.5 bg-ink-850" aria-label="Centre on selected" onClick={() => centerOn(selected, 1)}><LocateFixed size={15} /></button>}
            </div>
            {showMini && box && <Minimap lay={lay} nodes={filtered.nodes} colorMode={colorMode} view={view} box={box} selected={selected}
              onJump={(x, y) => setView({ ...view, x: box.width / 2 - x * view.k, y: box.height / 2 - y * view.k })} />}
            <div className="absolute left-3 bottom-3 text-[11px] text-ink-400 bg-ink-900/85 rounded px-2 py-1 flex items-center gap-1.5">
              <MapIcon size={12} />{filtered.nodes.length} of {data?.total_nodes} nodes · scroll to zoom · drag to pan · Ctrl+K to search
            </div>
          </div>
          <SidePanel id={selected} data={pkg.data} loading={pkg.loading} onOpenFinding={setFinding} />
        </div>
      )}

      {selected && <WherePanel id={selected} node={byId.get(selected)} data={pkg.data} loading={pkg.loading} onOpenFinding={setFinding} />}

      <Drawer open={!!finding} onClose={() => setFinding(null)} title={<span className="text-sm text-ink-300">Finding detail</span>}>
        {finding && <FindingDetail findingId={finding} />}
      </Drawer>
    </div>
  )
}

const KIND_WORD: Record<string, string> = { declared: 'declared in', locked: 'locked in', import: 'imported in', call: 'called in', signal: 'found in' }

function HoverCard({ h, box }: { h: { n: GraphNode; x: number; y: number }; box?: DOMRect }) {
  const n = h.n
  const W = 320
  const left = box && h.x + W + 24 > box.width ? h.x - W - 16 : h.x + 16
  const top = box ? Math.min(Math.max(8, h.y - 20), box.height - 250) : h.y
  const issue = n.top_issue
  return (
    <div className="absolute z-20 pointer-events-none rounded-xl border border-ink-500 bg-ink-900 shadow-[0_12px_40px_rgba(0,0,0,0.6)] p-3 text-xs" style={{ left, top, width: W }} role="tooltip">
      <div className="flex items-center gap-2">
        <span className="font-semibold text-ink-100 text-sm mono truncate">{n.name}{n.version && <span className="text-ink-400">@{n.version}</span>}</span>
        {n.priority_bucket && n.priority_bucket !== 'none' && <PriorityPill bucket={n.priority_bucket} value={n.priority} />}
      </div>
      <div className="text-ink-400 mt-0.5">{n.type === 'root' ? `${n.ecosystem} application component` : `${n.ecosystem} · ${n.direct ? 'direct' : 'transitive'} · ${n.scope ?? 'runtime'} · depth ${n.depth ?? '?'}`}</div>
      <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1 mt-2.5">
        <dt className="text-ink-400 flex items-center gap-1"><FileCode2 size={12} />File</dt>
        <dd className="mono text-ink-100 break-all">{n.type === 'root' ? (n.lockfile || n.manifest) : n.file || '—'}</dd>
        <dt className="text-ink-400">Location</dt>
        <dd className="text-ink-100">{n.type === 'root' ? 'project manifest' : n.line ? <>{KIND_WORD[n.location_kind || ''] || 'at'} <span className="mono">line {n.line}</span></> : 'line not recorded'}</dd>
        <dt className="text-ink-400">Last modified</dt>
        <dd className="text-ink-100">{n.modified ? fmtDate(n.modified) : 'not recorded by this input'}</dd>
        {n.type === 'package' && <><dt className="text-ink-400">Version published</dt><dd className="text-ink-100">{n.published ? fmtDate(n.published) : 'unknown'}</dd></>}
        {n.type === 'package' && <><dt className="text-ink-400">Issue</dt>
          <dd>{issue ? <span className="flex flex-col gap-0.5"><span className="flex items-center gap-1.5"><SeverityBadge s={issue.severity} /><span className="mono text-ink-200">{issue.id}</span></span><span className="text-ink-100 leading-snug">{issue.title}</span></span>
            : n.vuln_status === 'unverified' ? <span className="text-warn">not verified (no exact version or intelligence)</span> : <span className="text-ok">no known issues</span>}</dd></>}
        {n.type === 'package' && (n.vulnerability_count || n.signal_count) ? <><dt className="text-ink-400">Findings</dt><dd className="text-ink-100">{n.vulnerability_count} vulnerabilit{n.vulnerability_count === 1 ? 'y' : 'ies'} · {n.signal_count} signal{n.signal_count === 1 ? '' : 's'}</dd></> : null}
        {n.reach && <><dt className="text-ink-400">Reachability</dt><dd>{REACH_META[n.reach]?.label ?? n.reach}</dd></>}
        {n.provenance && n.provenance !== 'absent' && <><dt className="text-ink-400">Provenance</dt><dd className={n.provenance === 'verified' ? 'text-ok' : 'text-bad'}>{n.provenance.replace('_', ' ')}</dd></>}
      </dl>
      {n.type === 'package' && <div className="mt-2.5 pt-2 border-t border-ink-700 text-ink-400 flex items-center gap-1.5"><MousePointerClick size={12} />Click to trace paths and open the exact lines</div>}
    </div>
  )
}

function Minimap({ lay, nodes, colorMode, view, box, selected, onJump }: { lay: Layout; nodes: GraphNode[]; colorMode: ColorMode; view: { x: number; y: number; k: number }; box: DOMRect; selected: string | null; onJump: (x: number, y: number) => void }) {
  const W = 180, H = 120
  const s = Math.min(W / lay.width, H / lay.height)
  const vx = -view.x / view.k, vy = -view.y / view.k, vw = box.width / view.k, vh = box.height / view.k
  return (
    <div className="absolute right-3 bottom-3 rounded-lg border border-ink-700 bg-ink-950/90 p-1" aria-label="Minimap">
      <svg width={W} height={H} className="cursor-pointer" onMouseDown={(e) => e.stopPropagation()}
        onClick={(e) => { const r = e.currentTarget.getBoundingClientRect(); onJump((e.clientX - r.left) / s, (e.clientY - r.top) / s) }}>
        {nodes.map((n) => {
          const p = lay.pos.get(n.id)
          if (!p) return null
          return <rect key={n.id} x={p.x * s} y={p.y * s} width={Math.max(2, NODE_W * s)} height={Math.max(1.5, NODE_H * s)} rx={1}
            fill={n.id === selected ? '#e2e8f0' : nodeColor(n, colorMode) ?? '#334155'} />
        })}
        <rect x={vx * s} y={vy * s} width={vw * s} height={vh * s} fill="rgba(56,189,248,0.08)" stroke="#38bdf8" strokeWidth={1} />
      </svg>
    </div>
  )
}

function SidePanel({ id, data, loading, onOpenFinding }: { id: string | null; data: { package: PackageInfo; findings: Finding[]; plan: Plan | null; paths: string[][] } | null; loading: boolean; onOpenFinding: (id: string) => void }) {
  if (!id) return (
    <div className="card card-pad text-sm text-ink-400 flex flex-col items-center justify-center text-center gap-2 min-h-[200px]">
      <Crosshair className="text-accent" size={22} />
      Hover a package for its file, line, last modification and top issue. Click it to trace every path from your application and open the exact lines below.
    </div>
  )
  if (id.startsWith('root:')) return <div className="card card-pad text-sm"><div className="label mb-1">Application component</div><div className="text-ink-100 font-semibold">{labelFor(id).name}</div><div className="text-xs text-ink-400 mono mt-1 break-all">{id}</div></div>
  if (loading || !data) return <div className="card"><Loading /></div>
  const p = data.package
  const vulns = data.findings.filter((f) => f.kind === 'vulnerability')
  const sigs = data.findings.filter((f) => f.kind !== 'vulnerability')
  return (
    <div className="card card-pad space-y-4 max-h-[640px] overflow-y-auto scrollbar-thin fade-in">
      <div>
        <div className="flex items-center gap-2 flex-wrap">{p.max_severity && <SeverityBadge s={p.max_severity} />}<span className="chip bg-ink-750 text-ink-200">{p.direct ? 'direct' : 'transitive'}</span><span className="chip bg-ink-750 text-ink-200">{p.scope}</span></div>
        <div className="text-lg font-semibold text-ink-100 mt-1.5 mono break-all">{p.name}<span className="text-ink-400">@{p.version ?? '?'}</span></div>
        <div className="text-xs text-ink-400">{p.ecosystem} · depth {p.depth ?? '?'} · {p.dependents} dependent(s) · {p.vuln_status === 'checked' ? `checked (${p.osv_origin})` : p.vuln_status === 'unverified' ? 'NOT VERIFIED' : 'not applicable'}</div>
        {p.vuln_status === 'unverified' && <div className="mt-2"><Callout tone="warn">{p.vuln_status_reason}</Callout></div>}
      </div>
      {data.paths.length > 0 && (
        <div><div className="label mb-1.5">Attack paths ({data.paths.length})</div>
          <div className="space-y-1.5">{data.paths.slice(0, 5).map((path, i) => <PathView key={i} path={path} labels={labelFor} />)}</div></div>
      )}
      <div>
        <div className="label mb-1.5">Vulnerabilities ({vulns.length})</div>
        {vulns.length === 0 && <div className="text-sm text-ink-400">{p.vuln_status === 'checked' ? 'None known for this exact version.' : 'Not verified.'}</div>}
        <ul className="space-y-1">{vulns.map((f) => (
          <li key={f.id}><button className="w-full text-left rounded-lg px-2.5 py-2 hover:bg-ink-800 flex items-start gap-2" onClick={() => onOpenFinding(f.id)}>
            <SeverityBadge s={f.severity} /><span className="text-sm text-ink-100 flex-1 leading-snug">{f.title}<span className="block mono text-[11px] text-ink-400">{f.advisory?.id}</span></span><ReachBadge level={f.reachability?.level} />
          </button></li>))}</ul>
      </div>
      {sigs.length > 0 && (
        <div><div className="label mb-1.5">Signals ({sigs.length})</div>
          <ul className="space-y-1">{sigs.map((f) => (
            <li key={f.id}><button className="w-full text-left rounded-lg px-2.5 py-2 hover:bg-ink-800 flex items-center gap-2" onClick={() => onOpenFinding(f.id)}>
              <KindBadge k={f.kind} /><span className="text-sm text-ink-100 flex-1">{f.title}</span></button></li>))}</ul></div>
      )}
      {data.plan && (
        <div className="rounded-lg border border-ink-700 bg-ink-900 p-3">
          <div className="label mb-1.5">Recommended fix</div>
          <div className="flex items-center gap-2 flex-wrap"><StateBadge s={data.plan.state} /><FixConfBadge c={data.plan.fix_confidence} /></div>
          <div className="mono text-sm text-ink-100 mt-1.5">{data.plan.installed} → {data.plan.target ?? 'no verified fix'}</div>
          {data.plan.actions[0] && <code className="mono text-xs text-accent block mt-1">{data.plan.actions[0].command}</code>}
        </div>
      )}
      <Link className="btn-ghost w-full justify-center" to={`/package?id=${encodeURIComponent(p.id)}`}>Open package intelligence</Link>
    </div>
  )
}

function WherePanel({ id, node, data, loading, onOpenFinding }: { id: string; node?: GraphNode; data: { package: PackageInfo; findings: Finding[] } | null; loading: boolean; onOpenFinding: (id: string) => void }) {
  if (id.startsWith('root:')) {
    return (
      <div id="where-panel" className="mt-4">
        <Card title="Application component" subtitle="Manifest and lockfile this component was read from">
          <dl className="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-1.5 text-sm">
            <dt className="text-ink-400">Manifest</dt><dd className="mono text-ink-100">{node?.manifest ?? '—'}</dd>
            <dt className="text-ink-400">Lockfile</dt><dd className="mono text-ink-100">{node?.lockfile ?? 'none'}</dd>
            <dt className="text-ink-400">Last modified</dt><dd className="text-ink-100">{node?.modified ? fmtDate(node.modified) : 'not recorded'}</dd>
          </dl>
        </Card>
      </div>
    )
  }
  const issues = data?.findings ?? []
  return (
    <div id="where-panel" className="mt-4 fade-in">
      <Card title={<span className="flex items-center gap-2"><FileCode2 size={15} /> Where the issue is{data ? <span className="mono text-ink-300 font-normal">— {data.package.name}@{data.package.version}</span> : null}</span>}
        subtitle="Exact lines in your repository: the vulnerable call, the declaration, the lockfile entry and imports. Excerpts were captured at scan time; secrets are redacted.">
        {loading || !data ? <Loading label="Loading locations" /> : (
          <>
            {issues.length > 0 && (
              <div className="flex flex-wrap gap-2 mb-4">
                {issues.slice(0, 10).map((f) => (
                  <button key={f.id} onClick={() => onOpenFinding(f.id)} className="flex items-center gap-1.5 rounded-lg border border-ink-700 bg-ink-900 px-2.5 py-1.5 text-xs hover:border-ink-500">
                    <SeverityBadge s={f.severity} /><span className="mono text-ink-200">{f.advisory?.id ?? f.signal}</span><span className="text-ink-300 truncate max-w-[16rem]">{f.title}</span>
                  </button>
                ))}
                {issues.length > 10 && <span className="text-xs text-ink-400 self-center">+{issues.length - 10} more</span>}
              </div>
            )}
            {!issues.length && <p className="text-sm text-ok mb-3">No known issues for this exact version — locations shown for reference.</p>}
            <LocationsExplorer locations={data.package.locations || []} title={`Locations of ${data.package.name}`} />
          </>
        )}
      </Card>
    </div>
  )
}
