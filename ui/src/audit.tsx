import { useEffect, useState, type ReactNode } from 'react'
import { get, type AuditEntry } from './api'
import { builtinName } from './connections'
import { Loading, many, Problem, When, person, useAction } from './lib'

const M = ({ children }: { children: ReactNode }) => <span className="mono">{children}</span>
const alertNames: Record<string, string> = {
  ALERT_KIND_REQUEST_WAITING: 'waiting requests', ALERT_KIND_AGENT_SILENT: 'silent agents', ALERT_KIND_DENIED_JUMP: 'denied connections', ALERT_KIND_RESTRICTIVE_OFF: 'restrictive mode switched off', ALERT_KIND_RULE_ENDING: 'ending rules',
}
const roles: Record<string, string> = { viewer: 'viewer', approver: 'approver', editor: 'editor', admin: 'administrator' }

// where reads "cluster/namespace/kind/name", in which later parts can be empty.
function where(target = '') {
  const [cluster, ns, , name] = target.split('/')
  const inside = name ? <M>{ns}/{name}</M> : ns ? <M>{ns}</M> : null
  return { inside, cluster: cluster || 'all clusters' }
}
function Place({ target }: { target?: string }) {
  const p = where(target)
  return p.inside ? <>{p.inside} in {p.cluster}</> : <>{p.cluster}</>
}

// duration turns "24h0m0s" into words.
function duration(t = '') {
  const [h = 0, m = 0, s = 0] = (/^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$/.exec(t)?.slice(1) ?? []).map(x => Number(x ?? 0))
  if (h && h % 24 === 0 && !m && !s) return many(h / 24, 'day')
  return [h && many(h, 'hour'), m && many(m, 'minute'), s && many(s, 'second')].filter(Boolean).join(' ') || t
}

function sentence(e: AuditEntry): ReactNode {
  const d = Object.fromEntries(Object.entries(e.detail ?? {}).map(([k, v]) => [k, String(v)])) as Record<string, string | undefined>
  switch (e.action) {
    case 'rule.create': return <>Created rule {d.name}</>
    case 'rule.update': return <>Edited rule {d.name}</>
    case 'rule.delete': return <>Deleted rule {d.name}</>
    case 'request.close': return <>{d.state === 'REQUEST_STATE_ALLOWED' ? 'Allowed' : d.state === 'REQUEST_STATE_DENIED' ? 'Denied' : 'Dismissed'} {where(e.target).inside}{d.peer && <> {d.direction === 'DIRECTION_INGRESS' ? 'from' : 'to'} <M>{d.peer}</M></>}</>
    case 'mode.set': return d.mode === 'MODE_UNSPECIFIED' ? <>Removed the own mode of <Place target={e.target} /></> : <>Switched <Place target={e.target} /> to {d.mode === 'MODE_RESTRICTIVE' ? 'restrictive' : 'permissive'}</>
    case 'exemption.set': { const name = builtinName[d.exemption ?? ''] ?? d.exemption; return d.state === 'on' || d.state === 'off' ? <>Switched {name} {d.state} in <Place target={e.target} /></> : <>Removed the setting of {name} in <Place target={e.target} /></> }
    case 'grant.set': { const who = e.target?.replace(/^(user|group)\//, ''), at = d.namespace ? <><M>{d.namespace}</M> in {d.cluster || 'all clusters'}</> : d.cluster || 'all clusters'; return roles[d.role ?? ''] ? <>Made {who} {roles[d.role!]} for {at}</> : <>Removed the role of {who} for {at}</> }
    case 'cluster.put': return <>Saved cluster {e.target}</>
    case 'cluster.delete': return <>Removed cluster {e.target}</>
    case 'identity.revoke': return <>Revoked the certificates of <M>{e.target}</M></>
    case 'alert.set': return <>Switched alerts about {alertNames[e.target ?? ''] ?? e.target} {d.enabled === 'true' ? 'on' : 'off'}{d.destination && <>, sent to {d.destination}</>}</>
    case 'alert.repeat': return <>Alerts repeat after {duration(e.target)}</>
    case 'destination.create': return <>Added alert destination {e.target}</>
    case 'destination.update': return <>Changed alert destination {e.target}</>
    case 'destination.delete': return <>Deleted alert destination {e.target}</>
    case 'app.connect': return <>Connected the app {e.target}</>
    case 'app.disconnect': return <>Disconnected the app {e.target}{d.user && <> of {person(d.user)}</>}</>
  }
  return <>{e.action} {e.target}</>
}

export function AuditTable() {
  const [entries, setEntries] = useState<AuditEntry[]>()
  const [end, setEnd] = useState(false)
  const act = useAction()
  const load = (before?: string) => act.run(async () => {
    const { entries: l = [] } = await get<{ entries?: AuditEntry[] }>('audit', { before, limit: 20 })
    setEntries(old => (before ? [...(old ?? []), ...l] : l))
    setEnd(l.length < 20)
  })
  useEffect(() => { load() }, [])
  return <><Problem>{act.error}</Problem>
    {!entries ? !act.error && <Loading /> : <div className="scroll"><table className="t w560"><thead><tr><th scope="col" style={{ width: '18%' }}>When</th><th scope="col" style={{ width: '24%' }}>Who</th><th scope="col">What</th></tr></thead>
      <tbody>{entries.map(e => {
        const reason = String(e.detail?.reason ?? ''), app = String(e.detail?.app ?? '')
        return <tr key={e.id}><th scope="row" className="strong"><When t={e.at} today /></th><td className="breaks">{person(e.actor)}{app && <div className="muted small">through {app}</div>}</td><td className="breaks">{sentence(e)}{reason && <div className="muted small">{reason}</div>}</td></tr>
      })}</tbody></table></div>}
    {entries && !end && <div><button type="button" onClick={() => load(entries.at(-1)?.id)} disabled={act.busy}>Show older entries</button></div>}</>
}
