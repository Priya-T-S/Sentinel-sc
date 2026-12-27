// Graph layouts: layered (left -> right by dependency depth) and radial (application at the centre, rings by depth).
import type { GraphEdge, GraphNode } from '../types'

export const NODE_W = 176
export const NODE_H = 38
const COL_GAP = 96
const ROW_GAP = 14
const MAX_ROWS = 14
const SEV_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0, unknown: 0 }

export interface Pos { x: number; y: number; layer: number }   // top-left corner of the node box
export interface Layout { pos: Map<string, Pos>; width: number; height: number; kind: 'layered' | 'radial'; cx?: number; cy?: number; rings?: number[] }

function layering(nodes: GraphNode[], edges: GraphEdge[]) {
  const parents = new Map<string, string[]>()
  const children = new Map<string, string[]>()
  for (const e of edges) {
    if (!parents.has(e.to)) parents.set(e.to, [])
    parents.get(e.to)!.push(e.from)
    if (!children.has(e.from)) children.set(e.from, [])
    children.get(e.from)!.push(e.to)
  }
  const layer = new Map<string, number>()
  const q: string[] = []
  for (const n of nodes) if (n.type === 'root') { layer.set(n.id, 0); q.push(n.id) }
  while (q.length) {
    const id = q.shift()!
    for (const c of children.get(id) || []) if (!layer.has(c)) { layer.set(c, layer.get(id)! + 1); q.push(c) }
  }
  for (const n of nodes) if (!layer.has(n.id)) layer.set(n.id, n.depth ?? 1)
  const layers: string[][] = []
  for (const n of nodes) { const l = layer.get(n.id)!; (layers[l] ||= []).push(n.id) }
  const byId = new Map(nodes.map((n) => [n.id, n]))
  layers.forEach((ids) => ids?.sort((a, b) => (SEV_RANK[byId.get(b)?.max_severity || ''] ?? -1) - (SEV_RANK[byId.get(a)?.max_severity || ''] ?? -1)
    || (byId.get(a)!.name || '').localeCompare(byId.get(b)!.name || '')))
  // barycenter sweeps to reduce crossings
  const pos = new Map<string, number>()
  const setPos = () => layers.forEach((ids) => ids?.forEach((id, i) => pos.set(id, i / Math.max(1, ids.length - 1))))
  setPos()
  for (let sweep = 0; sweep < 4; sweep++) {
    for (let l = 1; l < layers.length; l++) {
      if (!layers[l]) continue
      const bc = (id: string) => { const ps = (parents.get(id) || []).filter((p) => layer.get(p) === l - 1); return ps.length ? ps.reduce((a, p) => a + (pos.get(p) ?? 0), 0) / ps.length : pos.get(id) ?? 0 }
      layers[l].sort((a, b) => bc(a) - bc(b))
      setPos()
    }
  }
  return { layers, layer, parents, children }
}

export function layeredLayout(nodes: GraphNode[], edges: GraphEdge[]): Layout {
  const { layers } = layering(nodes, edges)
  const p = new Map<string, Pos>()
  const subCols = layers.map((ids) => Math.max(1, Math.ceil((ids?.length || 0) / MAX_ROWS)))
  const rowsPer = layers.map((ids, l) => Math.ceil((ids?.length || 0) / subCols[l]))
  const height = Math.max(...rowsPer, 1) * (NODE_H + ROW_GAP) + 40
  let x0 = 20
  layers.forEach((ids, l) => {
    if (!ids) return
    const rows = rowsPer[l]
    const off = (height - rows * (NODE_H + ROW_GAP)) / 2
    ids.forEach((id, i) => {
      const sc = Math.floor(i / rows), row = i % rows
      p.set(id, { x: x0 + sc * (NODE_W + 24), y: off + row * (NODE_H + ROW_GAP), layer: l })
    })
    x0 += subCols[l] * (NODE_W + 24) - 24 + COL_GAP
  })
  return { pos: p, width: x0 + 20 - COL_GAP, height, kind: 'layered' }
}

export function radialLayout(nodes: GraphNode[], edges: GraphEdge[]): Layout {
  const { layers, parents } = layering(nodes, edges)
  const angle = new Map<string, number>()
  // ring radius grows so that each ring has room for its nodes (arc length per node ~ NODE_W * 1.3, boxes are wide)
  const radii: number[] = []
  layers.forEach((ids, l) => {
    if (l === 0) { radii[0] = 0; return }
    const need = ((ids?.length || 0) * NODE_W * 1.3) / (2 * Math.PI)
    radii[l] = Math.max((radii[l - 1] || 0) + (l === 1 ? 190 : 150), need)
  })
  const radius = (l: number) => radii[l] ?? 0
  const p = new Map<string, Pos>()
  layers.forEach((ids, l) => {
    if (!ids) return
    if (l === 0) {
      ids.forEach((id, i) => angle.set(id, (2 * Math.PI * i) / Math.max(1, ids.length)))
    } else {
      // keep children near their parents' angle, then spread evenly in that order
      const want = (id: string) => {
        const ps = (parents.get(id) || []).filter((x) => angle.has(x))
        if (!ps.length) return 0
        const sx = ps.reduce((a, x) => a + Math.cos(angle.get(x)!), 0), sy = ps.reduce((a, x) => a + Math.sin(angle.get(x)!), 0)
        return Math.atan2(sy, sx)
      }
      const ordered = [...ids].sort((a, b) => ((want(a) + 2 * Math.PI) % (2 * Math.PI)) - ((want(b) + 2 * Math.PI) % (2 * Math.PI)))
      const start = ordered.length ? want(ordered[0]) : 0
      ordered.forEach((id, i) => angle.set(id, start + (2 * Math.PI * i) / ordered.length))
    }
  })
  const maxR = Math.max(...layers.map((_, l) => radius(l)), 200)
  const cx = maxR + NODE_W, cy = maxR + NODE_H * 2
  layers.forEach((ids, l) => ids?.forEach((id, i) => {
    if (l === 0) {   // application components stacked in the centre
      const off = (i - (ids.length - 1) / 2) * (NODE_H + 12)
      p.set(id, { x: cx - NODE_W / 2, y: cy + off - NODE_H / 2, layer: 0 })
      return
    }
    const r = radius(l), a = angle.get(id) ?? 0
    p.set(id, { x: cx + r * Math.cos(a) - NODE_W / 2, y: cy + r * Math.sin(a) - NODE_H / 2, layer: l })
  }))
  return { pos: p, width: cx * 2, height: cy * 2, kind: 'radial', cx, cy, rings: radii.slice(1) }
}

export function edgePath(a: Pos, b: Pos, kind: Layout['kind']): string {
  if (kind === 'radial') {
    const x1 = a.x + NODE_W / 2, y1 = a.y + NODE_H / 2, x2 = b.x + NODE_W / 2, y2 = b.y + NODE_H / 2
    const mx = (x1 + x2) / 2, my = (y1 + y2) / 2
    return `M${x1},${y1} Q${mx + (y2 - y1) * 0.08},${my - (x2 - x1) * 0.08} ${x2},${y2}`
  }
  const x1 = a.x + NODE_W, y1 = a.y + NODE_H / 2, x2 = b.x, y2 = b.y + NODE_H / 2
  if (x2 <= x1) return `M${x1},${y1} C${x1 + 60},${y1 - 60} ${x2 - 60},${y2 - 60} ${x2},${y2}`
  return `M${x1},${y1} C${(x1 + x2) / 2},${y1} ${(x1 + x2) / 2},${y2} ${x2},${y2}`
}

/** Number of risky packages reachable through each node (used to size edges by risk flow). */
export function riskFlow(nodes: GraphNode[], edges: GraphEdge[]): Map<string, number> {
  const children = new Map<string, string[]>()
  for (const e of edges) { if (!children.has(e.from)) children.set(e.from, []); children.get(e.from)!.push(e.to) }
  const risky = new Set(nodes.filter((n) => (n.vulnerability_count || 0) + (n.signal_count || 0) > 0).map((n) => n.id))
  const memo = new Map<string, Set<string>>()
  const visit = (id: string, stack: Set<string>): Set<string> => {
    if (memo.has(id)) return memo.get(id)!
    if (stack.has(id)) return new Set()
    stack.add(id)
    const out = new Set<string>(risky.has(id) ? [id] : [])
    for (const c of children.get(id) || []) visit(c, stack).forEach((x) => out.add(x))
    stack.delete(id)
    memo.set(id, out)
    return out
  }
  const counts = new Map<string, number>()
  for (const n of nodes) counts.set(n.id, visit(n.id, new Set()).size)
  return counts
}
