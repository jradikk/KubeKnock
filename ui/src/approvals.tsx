import { useMemo, useState } from 'react'
import { call, type Request } from './api'
import { Ago, Choice, Empty, Loading, Page, Problem, can, count, directionName, peerDetail, peerKind, peerText, protocolName, useApp, useData, workload } from './lib'

type Sort = 'new' | 'old' | 'attempts'
type State = 'REQUEST_STATE_PENDING' | 'REQUEST_STATE_ALLOWED' | 'REQUEST_STATE_DENIED' | 'REQUEST_STATE_DISMISSED'
const lengths: [string, string][] = [['900s', '15 minutes'], ['3600s', '1 hour'], ['28800s', '8 hours'], ['86400s', '1 day'], ['604800s', '7 days']]

export function Approvals() {
  const { me, cluster } = useApp()
  const [state, setState] = useState<State>('REQUEST_STATE_PENDING')
  const [sort, setSort] = useState<Sort>('old')
  const [filter, setFilter] = useState('')
  const [direction, setDirection] = useState('')
  const [chosen, setChosen] = useState<Set<string>>(new Set())
  const [period, setPeriod] = useState('3600s')
  const [comment, setComment] = useState('')
  const [both, setBoth] = useState(false)
  const [busy, setBusy] = useState(false)
  const [problems, setProblems] = useState<string[]>([])
  const { data, error, reload } = useData<{ requests?: Request[]; pending?: number }>('requests', { cluster, state, limit: 1000 }, 2000)

  const list = useMemo(() => {
    const f = filter.trim().toLowerCase()
    const l = (data?.requests ?? []).filter(r => (!direction || r.direction === direction) && (!f || `${r.cluster} ${workload(r.workload, r.namespace)} ${peerText(r.peer)} ${peerDetail(r.lastPeer)} ${r.process ?? ''} ${r.port}`.toLowerCase().includes(f)))
    const t = (r: Request) => Date.parse(r.firstSeen ?? '')
    return l.sort((a, b) => (sort === 'attempts' ? Number(b.attempts) - Number(a.attempts) : sort === 'new' ? t(b) - t(a) : t(a) - t(b)))
  }, [data, filter, direction, sort])
  const pending = state === 'REQUEST_STATE_PENDING'
  const mine = list.filter(r => pending && can(me, 'ROLE_APPROVER', r.cluster, r.namespace))
  // Only what is on the screen: a filter must never hide something that is decided.
  const picked = mine.filter(r => chosen.has(r.id))

  const decide = async (what: 'allow' | 'deny' | 'dismiss', always: boolean, items: Request[]) => {
    setBusy(true)
    setProblems([])
    const bad: string[] = []
    for (const r of items) {
      try {
        if (what === 'dismiss') await call('POST', `requests/${r.id}/dismiss`, {}, { comment })
        else await call('POST', `requests/${r.id}/decide`, {}, { action: what === 'allow' ? 'ACTION_ALLOW' : 'ACTION_DENY', comment, bothSides: both, ...(always ? { always: true } : { period }) })
      } catch (e) {
        // One rule can cover several requests, so a later one may be closed already.
        if ((e as { status?: number }).status !== 409) bad.push(`${workload(r.workload, r.namespace)} ${directionName(r.direction)} ${peerText(r.peer)}: ${(e as Error).message}`)
      }
    }
    setProblems(bad)
    setChosen(new Set())
    if (!bad.length) setComment('')
    setBusy(false)
    reload()
  }
  const toggle = (id: string) => setChosen(c => { const n = new Set(c); if (!n.delete(id)) n.add(id); return n })
  const length = lengths.find(l => l[0] === period)![1]
  const grouped = picked.some(r => !r.peer)

  return <Page title="Approvals" intro="Connections that no rule covers. They wait until you decide.">
    <div className="filters">
      <Choice label="State" value={state} onChange={s => { setState(s); setChosen(new Set()) }} options={[['REQUEST_STATE_PENDING', 'Pending'], ['REQUEST_STATE_ALLOWED', 'Allowed'], ['REQUEST_STATE_DENIED', 'Denied'], ['REQUEST_STATE_DISMISSED', 'Dismissed']]} />
      <Choice label="Direction" value={direction} onChange={setDirection} options={[['', 'Both directions'], ['DIRECTION_EGRESS', 'Outgoing'], ['DIRECTION_INGRESS', 'Incoming']]} />
      <Choice label="Order" value={sort} onChange={setSort} options={[['old', 'Oldest first'], ['new', 'Newest first'], ['attempts', 'Most attempts first']]} />
      <input type="search" aria-label="Filter" placeholder="Filter by workload, peer or port" value={filter} onChange={e => setFilter(e.target.value)} />
    </div>
    <Problem>{error}</Problem>
    {problems.length > 0 && <Problem><ul>{problems.map(p => <li key={p}>{p}</li>)}</ul></Problem>}
    {mine.length > 0 && <section className="decide" aria-label="Decision">
      <label className="check"><input type="checkbox" checked={picked.length === mine.length} onChange={() => setChosen(picked.length === mine.length ? new Set() : new Set(mine.map(r => r.id)))} />{picked.length ? `${picked.length} selected` : 'Select all'}</label>
      <input aria-label="Reason" placeholder="Reason (optional)" value={comment} onChange={e => setComment(e.target.value)} maxLength={1000} />
      <Choice label="How long" value={period} onChange={setPeriod} options={lengths} />
      <label className="check" title="Also makes the rule that the workload on the other side needs"><input type="checkbox" checked={both} onChange={e => setBoth(e.target.checked)} />Both sides</label>
      <div className="buttons">
        <button className="primary" disabled={busy || !picked.length || grouped} onClick={() => decide('allow', false, picked)}>Allow for {length}</button>
        <button disabled={busy || !picked.length || grouped} onClick={() => decide('allow', true, picked)}>Always allow</button>
        <button className="danger" disabled={busy || !picked.length || grouped} onClick={() => decide('deny', false, picked)}>Deny for {length}</button>
        <button className="danger" disabled={busy || !picked.length || grouped} onClick={() => decide('deny', true, picked)}>Always deny</button>
        <button className="plain" disabled={busy || !picked.length} onClick={() => decide('dismiss', false, picked)}>Dismiss</button>
      </div>
      {grouped && <p className="muted">“More destinations” stands for many addresses, so no single rule fits. You can dismiss it.</p>}
    </section>}
    {!data ? !error && <Loading /> : !list.length ? <Empty title={pending ? 'Nothing is waiting' : 'Nothing here'}>{pending ? 'New requests appear here by themselves.' : undefined}</Empty>
      : <table><thead><tr>{pending && <th><span className="hidden">Select</span></th>}<th>Workload</th><th>Connection</th><th>Port</th><th className="num">Attempts</th><th>First seen</th><th>Last seen</th>{!pending && <th>Decision</th>}</tr></thead>
        <tbody>{list.map(r => <tr key={r.id} className={chosen.has(r.id) ? 'chosen' : ''}>
          {pending && <td><input type="checkbox" aria-label={`Select ${workload(r.workload, r.namespace)} ${directionName(r.direction)} ${peerText(r.peer)}`} checked={chosen.has(r.id)} disabled={!mine.includes(r)} onChange={() => toggle(r.id)} /></td>}
          <td><b>{workload(r.workload, r.namespace)}</b><small>{r.workload?.kind}{!cluster && ` in ${r.cluster}`}{r.workloadGone && <span className="tag warn">⚠ Workload gone</span>}</small></td>
          <td><span className="muted">{directionName(r.direction)}</span> <b>{peerText(r.peer)}</b><small>{[peerKind(r.peer), peerDetail(r.lastPeer), r.process && `by ${r.process}`].filter(Boolean).join(' · ')}</small></td>
          <td>{r.peer ? `${protocolName(r.protocol)} ${r.port}` : ''}</td><td className="num">{count(r.attempts)}</td><td><Ago t={r.firstSeen} /></td><td><Ago t={r.lastSeen} /></td>
          {!pending && <td>{r.decidedBy} <Ago t={r.decidedAt} />{r.comment && <small>{r.comment}</small>}</td>}
        </tr>)}</tbody></table>}
  </Page>
}
