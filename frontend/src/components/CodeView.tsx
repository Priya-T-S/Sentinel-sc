import { Bug, FileCode2, FileLock2, FileText, Flame, Import, ShieldAlert } from 'lucide-react'
import { useEffect, useState } from 'react'
import type { CodeLocation } from '../types'
import { fmtDate } from './ui'

export const LOC_META: Record<CodeLocation['kind'], { label: string; cls: string; icon: typeof Bug; explain: string }> = {
  call: { label: 'Vulnerable call', cls: 'text-sev-critical bg-sev-critical/10 border-sev-critical/40', icon: Flame,
    explain: 'Your code calls a function the advisory names as affected.' },
  signal: { label: 'Suspicious code', cls: 'text-fuchsia-300 bg-fuchsia-400/10 border-fuchsia-400/40', icon: ShieldAlert,
    explain: 'Risky pattern found inside the package source (read as text, never run).' },
  declared: { label: 'Declared', cls: 'text-accent bg-accent/10 border-accent/40', icon: FileText,
    explain: 'The manifest line that asks for this package.' },
  locked: { label: 'Locked', cls: 'text-sev-medium bg-sev-medium/10 border-sev-medium/40', icon: FileLock2,
    explain: 'The lockfile entry that pins the exact installed version.' },
  import: { label: 'Imported', cls: 'text-sev-high bg-sev-high/10 border-sev-high/40', icon: Import,
    explain: 'Where your application loads this package.' },
}

/** Read-only code excerpt with line numbers and the target line highlighted. Content is rendered as text (never HTML). */
export function CodeExcerpt({ loc }: { loc: CodeLocation }) {
  if (!loc.excerpt?.length) {
    return <div className="text-sm text-ink-400 p-4">No excerpt stored for this location (only kept for packages with findings or direct dependencies).</div>
  }
  const hl = loc.kind === 'call' ? 'bg-sev-critical/15 border-l-sev-critical' : loc.kind === 'signal' ? 'bg-fuchsia-400/15 border-l-fuchsia-400'
    : 'bg-accent/10 border-l-accent'
  return (
    <pre className="mono text-[12.5px] leading-6 bg-ink-950 rounded-lg border border-ink-700 overflow-auto scrollbar-thin py-2" aria-label={`${loc.file} around line ${loc.line}`}>
      {loc.excerpt.map((l) => (
        <div key={l.n} className={`flex border-l-2 ${l.n === loc.line ? hl : 'border-l-transparent'}`}>
          <span className={`select-none w-12 shrink-0 text-right pr-3 ${l.n === loc.line ? 'text-ink-100 font-semibold' : 'text-ink-500'}`}>{l.n}</span>
          <code className={`whitespace-pre pr-4 ${l.n === loc.line ? 'text-ink-100' : 'text-ink-300'}`}>{l.text || ' '}</code>
        </div>
      ))}
    </pre>
  )
}

/** List of locations on the left, the selected excerpt on the right. */
export function LocationsExplorer({ locations, title }: { locations: CodeLocation[]; title?: string }) {
  const [i, setI] = useState(0)
  useEffect(() => { setI(0) }, [locations])
  if (!locations.length) return <div className="text-sm text-ink-400">No source location recorded.</div>
  const cur = locations[Math.min(i, locations.length - 1)]
  const meta = LOC_META[cur.kind]
  return (
    <div className="grid lg:grid-cols-[minmax(240px,320px)_1fr] gap-3">
      <ul className="space-y-1.5" role="listbox" aria-label={title || 'Locations'}>
        {locations.map((l, k) => {
          const m = LOC_META[l.kind]
          const Icon = m.icon
          return (
            <li key={`${l.file}:${l.line}:${k}`}>
              <button role="option" aria-selected={k === i} onClick={() => setI(k)}
                className={`w-full text-left rounded-lg border px-3 py-2 transition-colors ${k === i ? m.cls : 'border-ink-700 hover:bg-ink-800'}`}>
                <div className="flex items-center gap-2 text-xs font-semibold"><Icon size={13} />{m.label}{l.symbol && <span className="mono font-normal opacity-80 truncate">{l.symbol}</span>}{l.test && <span className="chip bg-warn/10 text-warn">test</span>}</div>
                <div className="mono text-[11px] text-ink-300 mt-0.5 truncate">{l.file}:{l.line}</div>
              </button>
            </li>
          )
        })}
      </ul>
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 mb-2 text-xs">
          <span className={`chip border ${meta.cls}`}><meta.icon size={12} />{meta.label}</span>
          <span className="mono text-ink-100 flex items-center gap-1"><FileCode2 size={13} />{cur.file}<span className="text-ink-400">:{cur.line}</span></span>
          <span className="text-ink-400">Last modified: <span className="text-ink-200">{cur.modified ? fmtDate(cur.modified) : 'not recorded by this input'}</span></span>
          {cur.findings && cur.findings.length > 0 && <span className="text-ink-400">Issues: <span className="mono text-sev-high">{cur.findings.join(', ')}</span></span>}
        </div>
        <p className="text-xs text-ink-400 mb-2">{meta.explain}</p>
        <CodeExcerpt loc={cur} />
      </div>
    </div>
  )
}
