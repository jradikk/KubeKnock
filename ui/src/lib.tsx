import { createContext, useCallback, useContext, useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { get, type Cluster, type Direction, type Me, type Peer, type PeerInfo, type Port, type Protocol, type Role, type Verdict, type Workload } from './api'

// --- state that every screen needs
export interface App { me: Me; clusters: Cluster[]; cluster: string; setCluster: (c: string) => void; go: (path: string, state?: unknown) => void; reloadClusters: () => void }
export const AppContext = createContext<App>(null!)
export const useApp = () => useContext(AppContext)

const ranks: Role[] = ['ROLE_UNSPECIFIED', 'ROLE_VIEWER', 'ROLE_APPROVER', 'ROLE_EDITOR', 'ROLE_ADMIN']
// can only decides what to show. The server checks every call itself.
export function can(me: Me, role: Role, cluster?: string, namespace?: string) {
  return (me.grants ?? []).some(g => ranks.indexOf(g.role ?? 'ROLE_UNSPECIFIED') >= ranks.indexOf(role) && (!g.cluster || g.cluster === cluster) && (!g.namespace || g.namespace === namespace))
}

// useData loads now and, with an interval, again and again. Old answers that arrive
// late are dropped.
export function useData<T>(path: string | null, query: Record<string, string | number | boolean | undefined> = {}, every = 0) {
  const [data, setData] = useState<T>()
  const [error, setError] = useState<string>()
  const [turn, setTurn] = useState(0)
  const key = JSON.stringify([path, query])
  const shown = useRef('')
  useEffect(() => {
    if (!path) return
    const abort = new AbortController()
    let timer: ReturnType<typeof setTimeout> | undefined
    if (shown.current !== key) { setData(undefined); setError(undefined) }
    const load = async () => {
      try {
        const d = await get<T>(path, JSON.parse(key)[1], abort.signal)
        if (abort.signal.aborted) return
        shown.current = key
        setData(d)
        setError(undefined)
      } catch (e) {
        if (abort.signal.aborted) return
        setError((e as Error).message)
      }
      if (every) timer = setTimeout(load, every)
    }
    load()
    return () => { abort.abort(); clearTimeout(timer) }
  }, [key, every, turn])
  return { data, error, reload: useCallback(() => setTurn(t => t + 1), []) }
}

// useAction runs a change, shows that it runs, and keeps its error.
export function useAction() {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true)
    setError(undefined)
    try { await fn(); return true } catch (e) { setError((e as Error).message); return false } finally { setBusy(false) }
  }
  return { busy, error, run, clear: () => setError(undefined) }
}

// --- text
export const workload = (w?: Workload, ns?: string) => `${ns ? ns + '/' : ''}${w?.name ?? '?'}`
export const count = (n?: string | number) => Number(n ?? 0).toLocaleString('en')
export const protocolName = (p?: Protocol) => (p === 'PROTOCOL_UDP' ? 'UDP' : p === 'PROTOCOL_TCP' ? 'TCP' : '')
export const directionName = (d?: Direction) => (d === 'DIRECTION_INGRESS' ? 'from' : 'to')
export const portText = (p?: Port) => `${protocolName(p?.protocol)} ${p?.port || 'all ports'}`
export const portsText = (ps?: Port[]) => (ps?.length ? ps.map(portText).join(', ') : 'All ports')
export function peerText(p?: Peer): string {
  if (!p) return 'More destinations'
  if (p.any) return 'Anything'
  if (p.workload) return workload(p.workload.workload, p.workload.namespace)
  if (p.service) return `${p.service.namespace}/${p.service.name}`
  if (p.namespace) return `Namespace ${p.namespace}`
  return p.hostname || p.cidr?.replace(/\/(32|128)$/, '') || '?'
}
export const peerKind = (p?: Peer) => (!p ? '' : p.workload ? p.workload.workload?.kind ?? 'Workload' : p.service ? 'Service' : p.hostname ? 'Host name' : p.cidr ? 'Address' : '')
export function peerDetail(i?: PeerInfo) {
  return [...(i?.hostnames ?? []), i?.address].filter(Boolean).join(', ')
}
export function ago(t?: string) {
  if (!t) return ''
  const s = (Date.now() - Date.parse(t)) / 1000
  if (s < 5) return 'now'
  if (s < 60) return `${Math.floor(s)} s ago`
  if (s < 3600) return `${Math.floor(s / 60)} min ago`
  if (s < 48 * 3600) return `${Math.floor(s / 3600)} h ago`
  return `${Math.floor(s / 86400)} days ago`
}
export const time = (t?: string) => (t ? new Date(t).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' }) : '')
export const Ago = ({ t }: { t?: string }) => <time dateTime={t} title={time(t)}>{ago(t)}</time>

export const verdicts: { id: Verdict; label: string; css: string }[] = [
  { id: 'VERDICT_ALLOWED', label: 'Allowed', css: 'allowed' },
  { id: 'VERDICT_HELD', label: 'Held', css: 'held' },
  { id: 'VERDICT_OBSERVED', label: 'Allowed, no rule', css: 'observed' },
  { id: 'VERDICT_DENIED', label: 'Denied', css: 'denied' },
]
export const VerdictTag = ({ v }: { v?: Verdict }) => {
  const x = verdicts.find(x => x.id === v)
  return x ? <span className="tag"><i className={`dot ${x.css}`} />{x.label}</span> : null
}

// --- building blocks
export const Problem = ({ children }: { children?: ReactNode }) => (children ? <div className="problem" role="alert">{children}</div> : null)
export const Empty = ({ title, children }: { title: string; children?: ReactNode }) => <div className="empty"><h2>{title}</h2>{children && <p>{children}</p>}</div>
export const Loading = () => <p className="muted" role="status">Loading…</p>

export function Page({ title, intro, actions, children }: { title: string; intro?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  useEffect(() => { document.title = `${title} · KubeKnock` }, [title])
  return <main>
    <header className="page"><div><h1>{title}</h1>{intro && <p className="muted">{intro}</p>}</div><div className="actions">{actions}</div></header>
    {children}
  </main>
}

export function Dialog({ title, onClose, children, wide }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const d = ref.current!
    d.showModal()
    return () => d.close()
  }, [])
  return <dialog ref={ref} className={wide ? 'wide' : ''} aria-label={title} onCancel={e => { e.preventDefault(); onClose() }}>
    <header><h2>{title}</h2><button type="button" className="plain" onClick={onClose} aria-label="Close">✕</button></header>
    {children}
  </dialog>
}

// Confirm asks for a reason, which goes into the history.
export function Confirm({ title, children, action, danger, onClose, onConfirm }: { title: string; children?: ReactNode; action: string; danger?: boolean; onClose: () => void; onConfirm: (comment: string) => Promise<unknown> }) {
  const [comment, setComment] = useState('')
  const act = useAction()
  const submit = async (e: FormEvent) => { e.preventDefault(); if (await act.run(() => onConfirm(comment))) onClose() }
  return <Dialog title={title} onClose={onClose}>
    <form onSubmit={submit}>
      {children}
      <Field label="Reason (optional)"><input value={comment} onChange={e => setComment(e.target.value)} maxLength={1000} /></Field>
      <Problem>{act.error}</Problem>
      <footer><button type="button" onClick={onClose}>Cancel</button><button className={danger ? 'danger' : 'primary'} disabled={act.busy}>{action}</button></footer>
    </form>
  </Dialog>
}

export const Field = ({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) => <label className="field"><span>{label}</span>{children}{hint && <small className="muted">{hint}</small>}</label>

export function Choice<T extends string>({ label, value, onChange, options }: { label: string; value: T; onChange: (v: T) => void; options: [T, string][] }) {
  return <select aria-label={label} value={value} onChange={e => onChange(e.target.value as T)}>{options.map(([v, t]) => <option key={v} value={v}>{t}</option>)}</select>
}

export const periods: [string, string][] = [['3600s', 'Last hour'], ['86400s', 'Last day'], ['604800s', 'Last 7 days'], ['2592000s', 'Last 30 days']]
