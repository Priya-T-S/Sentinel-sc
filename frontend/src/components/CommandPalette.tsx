import { Bot, ClipboardList, CornerDownLeft, GitBranch, History, LayoutDashboard, Package, Radar, Search, Settings, Wrench } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { api } from '../api'
import { useDebounced } from '../hooks'
import { useRouter } from '../router'
import { useScan } from '../state'
import { SeverityBadge } from './ui'

const PAGES = [
  { label: 'Overview', to: '/', icon: LayoutDashboard }, { label: 'Scan workspace', to: '/scan', icon: Radar },
  { label: 'Attack graph', to: '/graph', icon: GitBranch }, { label: 'Findings', to: '/findings', icon: ClipboardList },
  { label: 'Package intel', to: '/package', icon: Package }, { label: 'Remediation', to: '/remediation', icon: Wrench },
  { label: 'Agents', to: '/agents', icon: Bot }, { label: 'History & compare', to: '/history', icon: History },
  { label: 'Settings', to: '/settings', icon: Settings },
]

interface Item { key: string; label: string; hint?: string; to: string; icon?: typeof Package; severity?: string | null }

/** Ctrl/Cmd+K: jump to any page, package (graph or intel) or advisory search. */
export function CommandPalette() {
  const [open, setOpen] = useState(false)
  const [q, setQ] = useState('')
  const [sel, setSel] = useState(0)
  const [pkgs, setPkgs] = useState<{ id: string; name: string; version: string | null; max_severity: string | null; ecosystem: string }[]>([])
  const { navigate } = useRouter()
  const { scanId } = useScan()
  const dq = useDebounced(q, 150)
  const inputRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); setOpen((o) => !o) }
      if (e.key === 'Escape') setOpen(false)
    }
    window.addEventListener('keydown', onKey)
    const onOpen = () => setOpen(true)
    window.addEventListener('sentinel:palette', onOpen)
    return () => { window.removeEventListener('keydown', onKey); window.removeEventListener('sentinel:palette', onOpen) }
  }, [])
  useEffect(() => { if (open) { setQ(''); setSel(0); setTimeout(() => inputRef.current?.focus(), 0) } }, [open])
  useEffect(() => {
    if (!open || !scanId || dq.trim().length < 2) { setPkgs([]); return }
    api.get<{ items: typeof pkgs }>(`/api/scans/${scanId}/packages?q=${encodeURIComponent(dq.trim())}&page_size=8`)
      .then((r) => setPkgs(r.items)).catch(() => setPkgs([]))
  }, [dq, open, scanId])

  const items: Item[] = useMemo(() => {
    const ql = q.toLowerCase().trim()
    const pages = PAGES.filter((p) => !ql || p.label.toLowerCase().includes(ql)).map((p) => ({ key: 'p' + p.to, label: p.label, to: p.to, icon: p.icon, hint: 'Page' }))
    const pk = pkgs.flatMap((p) => [
      { key: 'g' + p.id, label: `${p.name}@${p.version ?? '?'}`, to: `/graph?node=${encodeURIComponent(p.id)}`, icon: GitBranch, hint: 'Show on graph', severity: p.max_severity },
      { key: 'i' + p.id, label: `${p.name}@${p.version ?? '?'}`, to: `/package?id=${encodeURIComponent(p.id)}`, icon: Package, hint: 'Package intel', severity: p.max_severity },
    ])
    const search = ql.length >= 3 ? [{ key: 'f' + ql, label: `Search findings for “${q.trim()}”`, to: `/findings?q=${encodeURIComponent(q.trim())}`, icon: Search, hint: 'Findings' }] : []
    return [...pk, ...pages, ...search]
  }, [q, pkgs])
  useEffect(() => { setSel(0) }, [items.length])

  if (!open) return null
  const go = (it: Item) => { setOpen(false); navigate(it.to) }
  return (
    <div className="fixed inset-0 z-[60] flex items-start justify-center pt-[12vh] px-4" role="dialog" aria-modal="true" aria-label="Command palette">
      <div className="absolute inset-0 bg-ink-950/70 backdrop-blur-sm" onClick={() => setOpen(false)} />
      <div className="relative w-full max-w-xl card shadow-2xl overflow-hidden fade-in">
        <div className="flex items-center gap-2 px-4 border-b border-ink-700">
          <Search size={16} className="text-ink-400" />
          <input ref={inputRef} value={q} onChange={(e) => setQ(e.target.value)} placeholder="Jump to a page, package or search findings…"
            className="flex-1 bg-transparent py-3.5 text-sm text-ink-100 placeholder:text-ink-400 focus:outline-none focus-visible:outline-none"
            onKeyDown={(e) => {
              if (e.key === 'ArrowDown') { e.preventDefault(); setSel((s) => Math.min(items.length - 1, s + 1)) }
              if (e.key === 'ArrowUp') { e.preventDefault(); setSel((s) => Math.max(0, s - 1)) }
              if (e.key === 'Enter' && items[sel]) go(items[sel])
            }} aria-label="Command palette search" />
          <kbd className="mono text-[10px] text-ink-400 border border-ink-600 rounded px-1.5 py-0.5">Esc</kbd>
        </div>
        <ul className="max-h-[55vh] overflow-y-auto scrollbar-thin p-2" role="listbox">
          {items.map((it, k) => {
            const Icon = it.icon || Package
            return (
              <li key={it.key} role="option" aria-selected={k === sel}>
                <button onMouseEnter={() => setSel(k)} onClick={() => go(it)}
                  className={`w-full flex items-center gap-3 rounded-lg px-3 py-2 text-left text-sm ${k === sel ? 'bg-accent/10 text-ink-100' : 'text-ink-300'}`}>
                  <Icon size={15} className={k === sel ? 'text-accent' : 'text-ink-400'} />
                  <span className="flex-1 truncate mono">{it.label}</span>
                  {it.severity && <SeverityBadge s={it.severity} />}
                  <span className="text-[11px] text-ink-500">{it.hint}</span>
                  {k === sel && <CornerDownLeft size={13} className="text-ink-400" />}
                </button>
              </li>
            )
          })}
          {!items.length && <li className="px-3 py-6 text-center text-sm text-ink-400">No matches.</li>}
        </ul>
        <div className="px-4 py-2 border-t border-ink-700 text-[11px] text-ink-500 flex gap-4"><span>↑↓ navigate</span><span>Enter open</span><span>Ctrl+K toggle</span></div>
      </div>
    </div>
  )
}
