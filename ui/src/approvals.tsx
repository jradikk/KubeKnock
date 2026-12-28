import { useMemo, useState } from 'react'
import { call, type Me, type Request } from './api'
import { Choice, Empty, Hidden, Loading, Note, Page, Problem, When, can, count, directionName, many, peerDetail, peerText, person, portText, useApp, useData, workload, type Options } from './lib'

type Sort = 'old' | 'new' | 'last' | 'attempts'
type State = 'REQUEST_STATE_PENDING' | 'REQUEST_STATE_ALLOWED' | 'REQUEST_STATE_DENIED' | 'REQUEST_STATE_DISMISSED'
const states: Options<State> = [['REQUEST_STATE_PENDING', 'Waiting'], ['REQUEST_STATE_ALLOWED', 'Allowed'], ['REQUEST_STATE_DENIED', 'Denied'], ['REQUEST_STATE_DISMISSED', 'Dismissed']]
const lengths: Options<string> = [['900s', '15 minutes'], ['3600s', '1 hour'], ['86400s', '1 day'], ['604800s', '7 days'], ['2592000s', '30 days'], ['always', 'Always']]

const line = (r: Request) => `${workload(r.workload, r.namespace)} ${directionName(r.direction)} ${peerText(r.peer)}`
// others lists the namespaces of the workloads at the other end.
const others = (r: Request) => (r.lastPeer?.namespace ? [r.lastPeer.namespace] : (r.lastPeer?.backends ?? []).map(b => b.namespace!))
const mayBoth = (me: Me, r: Request) => !!r.peer && others(r).length > 0 && others(r).every(ns => can(me, 'ROLE_APPROVER', r.cluster, ns))

export function Approvals() {
  const { me, cluster } = useApp()
  const [state, setState] = useState<State>('REQUEST_STATE_PENDING')
  const [sort, setSort] = useState<Sort>('old')
  const [filter, setFilter] = useState('')
  const [chosen, setChosen] = useState<Set<string>>(new Set())
  const [length, setLength] = useState('3600s')
  const [reason, setReason] = useState('')
  const [both, setBoth] = useState(true)
  const [busy, setBusy] = useState(false)
  const [done, setDone] = useState('')
  const [problems, setProblems] = useState<string[]>([])
  const { data, error, reload } = useData<{ requests?: Request[]; pending?: number }>('requests', { cluster, state, limit: 1000 }, 2000)

  const list = useMemo(() => {
    const f = filter.trim().toLowerCase(), t = (x?: string) => Date.parse(x ?? '')
    return (data?.requests ?? []).filter(r => !f || `${r.cluster} ${line(r)} ${peerDetail(r.peer, r.lastPeer)} ${r.process ?? ''} ${r.port}`.toLowerCase().includes(f))
      .sort((a, b) => (sort === 'attempts' ? Number(b.attempts) - Number(a.attempts) : sort === 'last' ? t(b.lastSeen) - t(a.lastSeen) : sort === 'new' ? t(b.firstSeen) - t(a.firstSeen) : t(a.firstSeen) - t(b.firstSeen)))
  }, [data, filter, sort])
  const waiting = state === 'REQUEST_STATE_PENDING'
  const mine = list.filter(r => waiting && can(me, 'ROLE_APPROVER', r.cluster, r.namespace))
  // Only what is on the screen: a filter must never hide something that is decided.
  const picked = mine.filter(r => chosen.has(r.id))
  const grouped = picked.some(r => !r.peer), withOther = picked.filter(r => others(r).length), canBoth = withOther.some(r => mayBoth(me, r))
  const approver = me.grants?.some(g => g.role && g.role !== 'ROLE_VIEWER' && g.role !== 'ROLE_UNSPECIFIED')

  const decide = async (what: 'Allowed' | 'Denied' | 'Dismissed') => {
    setBusy(true)
    setProblems([])
    setDone('')
    const bad: string[] = [], good: Request[] = []
    for (const r of picked) {
      try {
        if (what === 'Dismissed') await call('POST', `requests/${r.id}/dismiss`, {}, { comment: reason })
        else await call('POST', `requests/${r.id}/decide`, {}, { action: what === 'Allowed' ? 'ACTION_ALLOW' : 'ACTION_DENY', comment: reason, bothSides: both && mayBoth(me, r), ...(length === 'always' ? { always: true } : { period: length }) })
        good.push(r)
      } catch (e) {
        // One rule can cover several requests, so a later one may be closed already.
        if ((e as { status?: number }).status === 409) good.push(r)
        else bad.push(`${line(r)}: ${(e as Error).message}`)
      }
    }
    const which = good.length === 1 ? line(good[0]) : many(good.length, 'request')
    if (good.length) setDone(what === 'Dismissed' ? `Dismissed ${which}. No rule was made.` : `${what} ${which}, ${length === 'always' ? 'always' : `for ${lengths.find(l => l[0] === length)![1]}`}.`)
    setProblems(bad)
    setChosen(new Set())
    if (!bad.length) setReason('')
    setBusy(false)
    reload()
  }
  const toggle = (id: string) => { setDone(''); setChosen(c => { const n = new Set(c); if (!n.delete(id)) n.add(id); return n }) }
  const every = mine.length > 0 && picked.length === mine.length
  const word = states.find(s => s[0] === state)![1].toLowerCase()

  return <Page title="Approvals" intro="Connections that no rule covers. New requests appear here by themselves.">
    <Problem>{error}</Problem>
    <Note>{done}</Note>
    {problems.length > 0 && <Problem><ul>{problems.map(p => <li key={p}>{p}</li>)}</ul></Problem>}
    <div className="split">
      <section className="wide col" aria-label="Requests">
        <div className="between"><h2>{data ? count(list.length) : ''} {word}</h2>{mine.length > 0 && <button type="button" onClick={() => setChosen(every ? new Set() : new Set(mine.map(r => r.id)))}>{every ? 'Clear selection' : 'Select all'}</button>}</div>
        <div className="fields">
          <input type="search" aria-label="Find a request" placeholder="Find a request" value={filter} onChange={e => setFilter(e.target.value)} />
          <Choice label="Show" value={state} onChange={s => { setState(s); setChosen(new Set()); setDone('') }} options={states} />
          <Choice label="Order" value={sort} onChange={setSort} options={[['old', 'Oldest first'], ['new', 'Newest first'], ['last', 'Last attempt first'], ['attempts', 'Most attempts first']]} />
        </div>
        {!data ? !error && <Loading /> : !list.length ? (filter.trim() ? <Empty title="No requests match">Try another word.</Empty> : waiting ? <Empty title="Nothing is waiting">Every connection so far is covered by a rule or has been handled.</Empty> : <Empty title={`Nothing was ${word}`} />)
          : <div className="scroll"><table className="t w660"><thead><tr>{approver && waiting && <th scope="col" style={{ width: 46 }}><Hidden>Select</Hidden></th>}<th scope="col" style={{ width: '27%' }}>Workload</th><th scope="col">Where to</th><th scope="col" style={{ width: '9%' }}>Port</th><th scope="col" style={{ width: '12%' }}>Attempts</th><th scope="col" style={{ width: '17%' }}>Seen</th>{!waiting && <th scope="col" style={{ width: '20%' }}>Decision</th>}</tr></thead>
            <tbody>{list.map(r => {
              const more = [peerDetail(r.peer, r.lastPeer), r.process && `by ${r.process}`].filter(Boolean).join(', ')
              return <tr key={r.id} className={picked.includes(r) ? 'picked' : undefined}>
                {approver && waiting && <td><label className="pick"><input type="checkbox" aria-label={`Select ${line(r)}`} checked={picked.includes(r)} disabled={busy || !mine.includes(r)} onChange={() => toggle(r.id)} /></label></td>}
                <th scope="row"><div className="mono name">{workload(r.workload, r.namespace)}</div><div className="muted small">{r.cluster}{r.workloadGone && <span className="warn">, no longer running</span>}</div></th>
                <td><div className="request"><svg className="glyph" aria-hidden="true" width="26" height="22" viewBox="0 0 26 22" fill="none"><path d="M0 11h15" stroke="#152329" strokeWidth="1.8" /><path d="M19 1v20" stroke="#C2500A" strokeWidth="4" /></svg>
                  <div><span className="mono">{r.direction === 'DIRECTION_INGRESS' && 'from '}{peerText(r.peer)}</span>{more && <div className="muted small breaks">{more}</div>}</div></div></td>
                <td className="mono">{r.peer && portText(r)}</td>
                <td className="num"><strong>{count(r.attempts)}</strong><div aria-hidden="true" className="ticks" style={{ width: Math.min(Number(r.attempts), 12) * 5 }} /></td>
                <td className="small num"><div>Last <When t={r.lastSeen} within /></div><div className="muted">First <When t={r.firstSeen} within /></div></td>
                {!waiting && <td className="small"><div>{person(r.decidedBy)}, <When t={r.decidedAt} within /></div>{r.comment && <div className="muted breaks">{r.comment}</div>}</td>}
              </tr>
            })}</tbody></table></div>}
      </section>
      {waiting && approver && <section className="side col" aria-label="Decision">
        <div><h2>{!picked.length ? 'Select a request to decide on it' : picked.length === 1 ? 'Let this connection through?' : `Decide on ${picked.length} requests`}</h2>
          {picked.slice(0, 8).map(r => <div key={r.id} className="mono picked-one"><span className="name">{workload(r.workload, r.namespace)}</span><br /><span className="muted">{directionName(r.direction)} {peerText(r.peer)}{r.peer && `:${portText(r)}`}</span></div>)}
          {picked.length > 8 && <p className="muted small">and {picked.length - 8} more</p>}</div>
        <fieldset><legend>For how long</legend><div className="options">{lengths.map(([v, t]) => <button key={v} type="button" aria-pressed={v === length} onClick={() => setLength(v)}>{t}</button>)}</div></fieldset>
        <div className="field"><label htmlFor="why">Reason <span className="muted plain-text">(optional)</span></label><textarea id="why" rows={2} value={reason} onChange={e => setReason(e.target.value)} maxLength={1000} /></div>
        <label className="check top"><input type="checkbox" checked={both && canBoth} disabled={!canBoth} onChange={e => setBoth(e.target.checked)} /><span><strong>Both sides</strong><br /><span className="muted small">{canBoth ? 'Also create the rule that the workload at the other end needs.' : withOther.length ? 'You have no right to decide for the workload at the other end.' : 'Only when the other end is one of your workloads.'}</span></span></label>
        {grouped && <p className="small warn">“More destinations” stands for many addresses, so no single rule fits. You can dismiss it.</p>}
        <div className="col tight">
          <div className="options two"><button type="button" className="primary tall" disabled={busy || !picked.length || grouped} onClick={() => decide('Allowed')}>Allow</button><button type="button" className="dark tall" disabled={busy || !picked.length || grouped} onClick={() => decide('Denied')}>Deny</button></div>
          <button type="button" disabled={busy || !picked.length} onClick={() => decide('Dismissed')}>Dismiss</button>
          <span className="muted small">Dismiss makes no rule. The next attempt opens the request again.</span></div>
      </section>}
    </div>
  </Page>
}
