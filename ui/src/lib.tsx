import { cloneElement, createContext, useCallback, useContext, useEffect, useId, useRef, useState, type FormEvent, type ReactElement, type ReactNode } from 'react'
import { get, type Cluster, type Direction, type Me, type Peer, type PeerInfo, type Port, type Role, type Scope, type Verdict, type Workload } from './api'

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
export const count = (n?: string | number) => Number(n ?? 0).toLocaleString('en')
export const many = (n: number, one: string, more = `${one}s`) => `${count(n)} ${n === 1 ? one : more}`
export const upper = (s: string) => s.charAt(0).toUpperCase() + s.slice(1)
export const person = (name?: string) => (name === 'bootstrap-admin' ? 'admin' : name ?? '')
export const workload = (w?: Workload, ns?: string) => `${ns ? ns + '/' : ''}${w?.name ?? '?'}`
export const directionName = (d?: Direction) => (d === 'DIRECTION_INGRESS' ? 'from' : 'to')
// TCP is not named, because nearly everything uses it.
export const portText = (p?: Port) => (p?.protocol === 'PROTOCOL_UDP' ? `UDP${p.port ? ` ${p.port}` : ''}` : `${p?.port || 'TCP'}`)
// wayText says who connects to what. The port belongs to the side that accepts: to the
// peer of an outgoing connection, and to the workload itself of an incoming one.
export function wayText(c: Port & { direction?: Direction; peer?: Peer }) {
  const port = portText(c)
  if (c.direction !== 'DIRECTION_INGRESS') return `to ${peerText(c.peer)}${c.peer ? `:${port}` : ''}`
  return `from ${peerText(c.peer)}${c.peer ? ` on ${/^\d/.test(port) ? 'port ' : ''}${port}` : ''}`
}
export const portsText = (ps?: Port[]) => (ps?.length ? ps.map(portText).join(', ') : 'Any')
export const scopeText = (s?: Scope) => (s?.workload ? workload(s.workload, s.namespace) : s?.namespace ? `${s.namespace}/*` : 'Every workload')
export function peerText(p?: Peer): string {
  if (!p) return 'More destinations'
  if (p.any) return 'Any address'
  if (p.workload) return workload(p.workload.workload, p.workload.namespace)
  if (p.service) return `${p.service.namespace}/${p.service.name}`
  if (p.namespace) return `${p.namespace}/*`
  return p.hostname || p.cidr?.replace(p.cidr.includes(':') ? /\/128$/ : /\/32$/, '') || '?'
}
export const peerKind = (p?: Peer) => (!p ? '' : p.workload ? p.workload.workload?.kind ?? 'Workload' : p.service ? 'Service' : p.namespace ? 'Namespace' : '')
// peerDetail is what the peer's text does not say already.
export const peerDetail = (p?: Peer, i?: PeerInfo) => [...(i?.hostnames ?? []), i?.address].filter(x => x && x !== peerText(p)).join(', ')

const clock = (d: Date) => d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })
const midnight = (d: Date) => new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime()
// when is short, because dates stand in narrow columns. "today" is said only on request.
export function when(t?: string | number, today = false) {
  if (!t) return ''
  const d = new Date(t), days = Math.round((midnight(d) - midnight(new Date())) / 86400_000)
  if (days === 0) return today ? `Today, ${clock(d)}` : clock(d)
  if (days === -1) return `Yesterday, ${clock(d)}`
  if (days === 1) return `Tomorrow, ${clock(d)}`
  return `${day(d)}${d.getFullYear() !== new Date().getFullYear() ? ` ${d.getFullYear()}` : ''}, ${clock(d)}`
}
export const day = (t: string | number | Date) => new Date(t).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' })
export const fullTime = (t?: string | number) => (t ? new Date(t).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'medium' }) : '')
// inText starts a day with a small letter, for use within a sentence.
export const inText = (s: string) => s.replace(/^[TY]/, c => c.toLowerCase())
export const When = ({ t, today, within }: { t?: string; today?: boolean; within?: boolean }) => <time dateTime={t} title={fullTime(t)}>{within ? inText(when(t, today)) : when(t, today)}</time>
export function since(t?: string) {
  const s = Math.max(0, (Date.now() - Date.parse(t ?? '')) / 1000)
  return s < 120 ? 'a minute ago' : s < 7200 ? `${Math.floor(s / 60)} minutes ago` : s < 172800 ? `${Math.floor(s / 3600)} hours ago` : `${Math.floor(s / 86400)} days ago`
}

// --- the four results
type Look = 'allowed' | 'norule' | 'held' | 'denied'
export const verdicts: { id: Verdict; label: string; look: Look }[] = [
  { id: 'VERDICT_ALLOWED', label: 'Allowed', look: 'allowed' },
  { id: 'VERDICT_OBSERVED', label: 'Allowed without a rule', look: 'norule' },
  { id: 'VERDICT_HELD', label: 'Held', look: 'held' },
  { id: 'VERDICT_DENIED', label: 'Denied', look: 'denied' },
]
const looks: Record<Look | 'draft', { color: string; line: string; mark: string; width: number; dash?: string }> = {
  allowed: { color: '#1D6FA5', line: 'M1 8H41', mark: 'M37 4l4 4-4 4M22 1v4M22 11v4', width: 2.4 },
  draft: { color: '#1D6FA5', line: 'M1 8H40', mark: 'M37 4l4 4-4 4M22 1v4M22 11v4', width: 2.4, dash: '4 3' },
  norule: { color: '#3C86BC', line: 'M1 8H40', mark: 'M37 4l4 4-4 4', width: 2, dash: '4 3' },
  held: { color: '#C2500A', line: 'M1 8H20', mark: 'M22 1v14', width: 4 },
  denied: { color: '#152329', line: 'M1 8H18', mark: 'M21 1v14M28 1v14', width: 4 },
}
// Glyph is an arrow away from the workload on its left. For an incoming connection, back turns it.
export function Glyph({ look, back }: { look: Look | 'draft'; back?: boolean }) {
  const g = looks[look]
  return <svg className={back ? 'glyph back' : 'glyph'} aria-hidden="true" width="44" height="16" viewBox="0 0 44 16" fill="none" stroke={g.color}><path d={g.line} strokeWidth="1.8" strokeDasharray={g.dash} /><path d={g.mark} strokeWidth={g.width} /></svg>
}

// --- building blocks
export const Problem = ({ children }: { children?: ReactNode }) => (children ? <div className="problem" role="alert">{children}</div> : null)
export const Note = ({ children }: { children?: ReactNode }) => (children ? <div className="note" role="status">{children}</div> : null)
export const Empty = ({ title, children }: { title: string; children?: ReactNode }) => <div className="empty"><strong>{title}</strong>{children && <div className="muted">{children}</div>}</div>
export const Loading = () => <p className="muted" role="status">Loading…</p>
export const Hidden = ({ children }: { children: ReactNode }) => <span className="hidden">{children}</span>

export function Page({ title, intro, actions, children, wide }: { title: string; intro?: ReactNode; actions?: ReactNode; children: ReactNode; wide?: boolean }) {
  useEffect(() => { document.title = `${title} · KubeKnock` }, [title])
  return <main className="page"><div className={wide ? 'card roomy' : 'card'}>
    <header><div><h1>{title}</h1>{intro && <p>{intro}</p>}</div>{actions}</header>
    {children}
  </div></main>
}

// Link stays in the application, so that nothing has to load again.
export function Link({ to, className, children, ...rest }: { to: string; className?: string; children: ReactNode; 'aria-label'?: string; 'aria-current'?: 'page' }) {
  const { go } = useApp()
  return <a href={to} className={className} {...rest} onClick={e => { if (!e.metaKey && !e.ctrlKey && !e.shiftKey) { e.preventDefault(); go(to) } }}>{children}</a>
}

export function ChooseCluster({ page }: { page: string }) {
  const { clusters, setCluster } = useApp()
  if (!clusters.length) return <Empty title="No cluster is registered">An administrator can register one under Settings.</Empty>
  return <div className="empty"><strong>Choose a cluster</strong><div className="muted">{page} shows one cluster at a time.</div>
    <div className="row">{clusters.map(c => <button key={c.name} type="button" onClick={() => setCluster(c.name)}>{c.name}</button>)}</div></div>
}

export function Dialog({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const d = ref.current!
    d.showModal()
    return () => d.close()
  }, [])
  return <dialog ref={ref} aria-label={title} onCancel={e => { e.preventDefault(); onClose() }}>
    <header><h2>{title}</h2><button type="button" className="plain" onClick={onClose}>Close</button></header>
    {children}
  </dialog>
}

// Confirm asks for a reason, which goes into the audit log.
export function Confirm({ title, children, action, onClose, onConfirm }: { title: string; children?: ReactNode; action: string; onClose: () => void; onConfirm: (comment: string) => Promise<unknown> }) {
  const [comment, setComment] = useState('')
  const act = useAction()
  const submit = async (e: FormEvent) => { e.preventDefault(); if (await act.run(() => onConfirm(comment))) onClose() }
  return <Dialog title={title} onClose={onClose}>
    <form onSubmit={submit}>
      {children}
      <Field label="Reason (optional)"><input value={comment} onChange={e => setComment(e.target.value)} maxLength={1000} /></Field>
      <Problem>{act.error}</Problem>
      <footer><button type="button" onClick={onClose}>Cancel</button><button className="orange" disabled={act.busy}>{action}</button></footer>
    </form>
  </Dialog>
}

// Field names its control with a label beside it. Around a select, the label would
// also contain the text of all options.
export function Field({ label, hint, children }: { label: string; hint?: string; children: ReactElement<{ id?: string }> }) {
  const id = useId()
  return <div className="field"><label htmlFor={id}>{label}</label>{cloneElement(children, { id })}{hint && <small>{hint}</small>}</div>
}

export type Options<T extends string> = readonly (readonly [T, string])[]
export function Choice<T extends string>({ id, label, value, onChange, options, disabled }: { id?: string; label?: string; value: T; onChange: (v: T) => void; options: Options<T>; disabled?: boolean }) {
  return <select id={id} aria-label={label} value={value} disabled={disabled} onChange={e => onChange(e.target.value as T)}>{options.map(([v, t]) => <option key={v} value={v}>{t}</option>)}</select>
}
export function Segments<T extends string>({ label, value, onChange, options, mode, disabled }: { label: string; value: T | ''; onChange: (v: T) => void; options: Options<T>; mode?: boolean; disabled?: boolean }) {
  return <div className={mode ? 'segments mode' : 'segments'} role="group" aria-label={label}>{options.map(([v, t], i) =>
    <button key={v} type="button" className={mode && i === 1 ? 'on-dark' : undefined} aria-pressed={v === value} disabled={disabled} onClick={() => { if (v !== value) onChange(v) }}>{t}</button>)}</div>
}

export const periods = [['3600s', 'Last hour'], ['86400s', 'Last day'], ['604800s', '7 days'], ['2592000s', '30 days']] as const
