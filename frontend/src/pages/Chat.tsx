import { FormEvent, useState } from 'react'
import { api } from '../api'
import { useScan } from '../state'
import { Card } from '../components/ui'

type Message = { role: 'user' | 'assistant'; content: string }

export function ChatPage() {
  const { scanId, scans } = useScan()
  const [repositoryUrl, setRepositoryUrl] = useState('')
  const [input, setInput] = useState('')
  const [messages, setMessages] = useState<Message[]>([])
  const [sending, setSending] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function send(event: FormEvent) {
    event.preventDefault()
    const content = input.trim()
    if (!content || sending) return
    const next = [...messages, { role: 'user' as const, content }]
    setMessages(next)
    setInput('')
    setSending(true)
    setError(null)
    try {
      const response = await api.post<{ answer: string }>('/api/chat', {
        messages: next,
        repository_url: repositoryUrl.trim() || undefined,
        scan_id: scanId || undefined,
      })
      setMessages([...next, { role: 'assistant', content: response.answer }])
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Chat request failed.')
    } finally {
      setSending(false)
    }
  }

  const selected = scans.find((scan) => scan.id === scanId)

  return (
    <div className="max-w-5xl mx-auto p-4 md:p-8 space-y-5">
      <div>
        <h1 className="text-2xl font-semibold text-ink-100">Repository chat</h1>
        <p className="text-sm text-ink-400 mt-1">
          Ephemeral Grok chat with bounded repository context. Conversations are not stored.
        </p>
      </div>
      <Card title="Repository context">
        <div className="grid md:grid-cols-2 gap-3">
          <label className="text-xs text-ink-300">
            GitHub repository URL
            <input className="input mt-1 w-full" value={repositoryUrl}
              onChange={(e) => setRepositoryUrl(e.target.value)}
              placeholder="https://github.com/owner/repository" />
          </label>
          <div className="text-xs text-ink-300">
            Selected scan
            <div className="mt-1 rounded-lg border border-ink-700 bg-ink-850 px-3 py-2 text-ink-200">
              {selected ? `${selected.source_name} (${scanId?.slice(0, 8)})` : 'None'}
            </div>
          </div>
        </div>
        <div className="mt-3 flex items-center gap-3">
          <a className="btn-primary" href="/api/auth/github/start">Sign in with GitHub</a>
          <span className="text-xs text-ink-400">Private repository access is session-ephemeral.</span>
        </div>
      </Card>
      <Card title="Chat">
        <div className="min-h-72 max-h-[34rem] overflow-y-auto space-y-3 rounded-lg border border-ink-700 bg-ink-950 p-3">
          {messages.length === 0 && (
            <div className="text-sm text-ink-400">Ask about repository structure, a finding, or remediation approach.</div>
          )}
          {messages.map((message, index) => (
            <div key={index} className={`rounded-lg px-3 py-2 text-sm whitespace-pre-wrap ${message.role === 'user'
              ? 'ml-10 bg-accent/10 text-ink-100'
              : 'mr-10 border border-ink-700 text-ink-200'}`}>
              <div className="text-[10px] uppercase tracking-wide text-ink-400 mb-1">{message.role}</div>
              {message.content}
            </div>
          ))}
          {sending && <div className="text-xs text-ink-400">Thinking…</div>}
        </div>
        {error && <div className="mt-3 text-sm text-red-300">{error}</div>}
        <form onSubmit={send} className="mt-3 flex gap-2">
          <input className="input flex-1" value={input} onChange={(e) => setInput(e.target.value)}
            placeholder="Ask about this repository…" disabled={sending} />
          <button className="btn-primary" disabled={sending || !input.trim()}>{sending ? 'Sending…' : 'Send'}</button>
        </form>
      </Card>
    </div>
  )
}
