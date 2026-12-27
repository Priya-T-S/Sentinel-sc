import { ArrowLeft, CheckCircle2, GitBranch, LockKeyhole, Radar, ShieldCheck } from 'lucide-react'
import type { ReactNode } from 'react'
import { PageHeader } from '../components/Layout'
import { Card } from '../components/ui'
import { Link } from '../router'

export function DocsPage() {
  return (
    <div className="fade-in max-w-5xl mx-auto">
      <PageHeader title="About SENTINEL-SC" subtitle="A practical guide to what this project does and how it protects software supply chains." actions={<Link className="btn-ghost" to="/"><ArrowLeft size={15} /> Back to start</Link>} />
      <div className="grid lg:grid-cols-[1.2fr_0.8fr] gap-4">
        <Card title="What SENTINEL-SC does" subtitle="From repository URL to evidence-backed security posture.">
          <p className="text-sm leading-6 text-ink-300">SENTINEL-SC analyzes a repository's dependency manifests and lockfiles without installing or executing the scanned code. It matches exact package versions against vulnerability intelligence, reconstructs how risky packages reach the application, checks supply-chain signals, and proposes compatibility-aware fixes.</p>
          <div className="grid sm:grid-cols-2 gap-3 mt-5"><DocStep icon={<GitBranch size={17} />} title="1. Resolve" body="Resolve a public GitHub URL to an exact commit so results can be reproduced." /><DocStep icon={<Radar size={17} />} title="2. Analyze" body="Parse manifests, lockfiles, source locations, CI configuration, and package metadata." /><DocStep icon={<ShieldCheck size={17} />} title="3. Explain" body="Separate verified vulnerabilities from heuristic signals and unknowns." /><DocStep icon={<CheckCircle2 size={17} />} title="4. Remediate" body="Review verified fixes, policy results, evidence, and PR-style comparisons." /></div>
        </Card>
        <Card title="Safety and privacy" subtitle="Designed for local, read-only analysis.">
          <ul className="space-y-3 text-sm text-ink-300"><li className="flex gap-2"><LockKeyhole size={16} className="text-accent shrink-0 mt-0.5" />Repository archives are inspected in memory and are not installed or executed.</li><li className="flex gap-2"><LockKeyhole size={16} className="text-accent shrink-0 mt-0.5" />Archive traversal, symlink, size, depth, and decompression-bomb protections are enforced.</li><li className="flex gap-2"><LockKeyhole size={16} className="text-accent shrink-0 mt-0.5" />The local app binds to 127.0.0.1 and is intended for one-user desktop use.</li><li className="flex gap-2"><LockKeyhole size={16} className="text-accent shrink-0 mt-0.5" />Private repository connection is not enabled yet; authenticated GitHub integration can be added later.</li></ul>
        </Card>
      </div>
      <Card className="mt-4" title="Explore the workspace" subtitle="Start with a public repository, then follow the evidence through the product."><div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3"><Link className="btn-ghost justify-center" to="/"><GitBranch size={15} /> Start a scan</Link><Link className="btn-ghost justify-center" to="/findings"><Radar size={15} /> Review findings</Link><Link className="btn-ghost justify-center" to="/graph"><GitBranch size={15} /> Trace attack paths</Link><Link className="btn-ghost justify-center" to="/history"><CheckCircle2 size={15} /> Compare history</Link></div></Card>
    </div>
  )
}

function DocStep({ icon, title, body }: { icon: ReactNode; title: string; body: string }) {
  return <div className="rounded-lg border border-ink-700 bg-ink-900/60 p-3"><div className="flex items-center gap-2 text-sm font-semibold text-ink-100">{icon}{title}</div><p className="text-xs leading-5 text-ink-400 mt-1.5">{body}</p></div>
}
