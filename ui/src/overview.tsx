import { useState } from 'react'
import type { Overview, Request } from './api'
import { Empty, Link, Loading, Page, Problem, Segments, count, day, directionName, many, peerText, periods, portText, since as sinceText, upper, useApp, useData, verdicts, when, workload } from './lib'

const minute = 60_000, hour = 60 * minute
// How many bars a period has, and how long each is.
const shapes: Record<string, { n: number; size: number; per: string; each: string }> = {
  '3600s': { n: 12, size: 5 * minute, per: 'per 5 minutes', each: '5 minutes' },
  '86400s': { n: 24, size: hour, per: 'per hour', each: '1 hour' },
  '604800s': { n: 28, size: 6 * hour, per: 'per 6 hours', each: '6 hours' },
  '2592000s': { n: 30, size: 24 * hour, per: 'per day', each: '1 day' },
}
type Bar = { t: number; v: number[] } // v in the order of verdicts

function toBars(data: Overview, since: string): Bar[] {
  const { n, size } = shapes[since], step = Number.parseInt(data.step ?? '3600s') * 1000
  // The last bar ends with the entry that is being counted now.
  const end = (Math.floor(Date.now() / step) + 1) * step, first = end - n * size
  const bars = Array.from({ length: n }, (_, i) => ({ t: first + i * size, v: verdicts.map(() => 0) }))
  for (const h of data.hours ?? []) {
    const bar = bars[Math.floor((Date.parse(h.hour!) - first) / size)], k = verdicts.findIndex(v => v.id === h.verdict)
    if (bar && k >= 0) bar.v[k] += Number(h.count)
  }
  return bars
}

// nice rounds up to a number that reads well at the end of an axis.
function nice(n: number) {
  const p = 10 ** Math.floor(Math.log10(Math.max(n, 1)))
  return [1, 2, 3, 4, 5, 6, 8, 10].map(m => m * p).find(m => m >= n)!
}

function Bars({ bars, ks, low, at, setAt }: { bars: Bar[]; ks: [number, number]; low?: boolean; at?: number; setAt: (i?: number) => void }) {
  const max = nice(Math.max(...bars.map(b => b.v[ks[0]] + b.v[ks[1]])))
  const px = (v: number) => (v ? `max(2px, ${(v / max) * 97}%)` : 0)
  return <div className="chart">
    <div className="legend">{(low ? [...ks].reverse() : ks).map(k => <span key={k}><i aria-hidden="true" className={`c-${verdicts[k].look}`} />{verdicts[k].label}<strong>{count(bars.reduce((a, b) => a + b.v[k], 0))}</strong></span>)}</div>
    <div className="plot" aria-hidden="true">
      <div className={low ? 'bars low' : 'bars'} onMouseLeave={() => setAt()}>{bars.map((b, i) => <div key={b.t} className={i === at ? 'at' : undefined} onMouseEnter={() => setAt(i)}>
        {[ks[1], ks[0]].map(k => b.v[k] > 0 && <i key={k} className={`c-${verdicts[k].look}`} style={{ height: px(b.v[k]) }} />)}</div>)}</div>
      <div className="scale"><span>{count(max)}</span><span>0</span></div>
    </div>
  </div>
}

function Chart({ data, since }: { data: Overview; since: string }) {
  const [at, setAt] = useState<number>()
  const bars = toBars(data, since), { size, per, each } = shapes[since], b = at === undefined ? undefined : bars[at]
  const axis = (t: number) => (since === '3600s' || since === '86400s' ? when(t) : day(t))
  const start = (t: number) => (size >= 24 * hour ? day(t) : when(t, true))
  return <section className="wide col" aria-label={`Connections ${per}`}>
    <div className="between"><h2>Connections {per}</h2><span className="muted small num">{b ? `${start(b.t)}: ${count(b.v[0])} allowed, ${count(b.v[1])} without a rule, ${count(b.v[2])} held, ${count(b.v[3])} denied` : `Each bar is ${each}`}</span></div>
    <Bars bars={bars} ks={[0, 1]} at={at} setAt={setAt} />
    <Bars bars={bars} ks={[3, 2]} low at={at} setAt={setAt} />
    <div className="axis" aria-hidden="true"><span>{axis(bars[0].t)}</span><span>{axis(bars[bars.length / 2].t)}</span><span>Now</span></div>
    <details><summary>Show as a table</summary><div className="scroll"><table className="t w560"><thead><tr><th scope="col">From</th>{verdicts.map(v => <th key={v.id} scope="col">{v.label}</th>)}</tr></thead>
      <tbody>{bars.map(b => <tr key={b.t}><th scope="row">{start(b.t)}</th>{b.v.map((n, k) => <td key={k} className="num">{count(n)}</td>)}</tr>)}</tbody></table></div></details>
  </section>
}

function Waiting({ pending }: { pending: number }) {
  const { cluster } = useApp()
  const { data } = useData<{ requests?: Request[] }>(pending ? 'requests' : null, { cluster, limit: 4 }, 15000)
  if (!pending) return <section className="narrow waiting none" aria-label="Waiting requests"><h2>Nothing is waiting</h2><p className="muted">Every connection so far is covered by a rule or has been handled.</p></section>
  const list = data?.requests ?? []
  return <section className="narrow waiting" aria-label="Waiting requests">
    <div className="row"><strong className="big">{count(pending)}</strong><h2>{pending === 1 ? <>request is waiting<br />for a decision</> : <>requests are waiting<br />for a decision</>}</h2></div>
    <ul className="lines">{list.map(r => <li key={r.id} className="mono"><span className="name">{workload(r.workload, r.namespace)}</span><span className="to">{directionName(r.direction)} {peerText(r.peer)}{r.peer && `:${portText(r)}`}</span></li>)}
      {pending > list.length && list.length > 0 && <li className="more small">and {count(pending - list.length)} more</li>}</ul>
    <Link className="button orange" to="/approvals">Review requests</Link>
  </section>
}

export function agentsText(c?: { agents?: number; agentsSilent?: number }) {
  const all = c?.agents ?? 0, silent = c?.agentsSilent ?? 0
  return !all ? 'No agent yet' : silent ? `${count(all - silent)} of ${count(all)} healthy` : all === 1 ? 'Healthy' : `All ${count(all)} healthy`
}

export function OverviewPage() {
  const { cluster, clusters } = useApp()
  const [since, setSince] = useState('86400s')
  const { data, error } = useData<Overview>('overview', { cluster, since }, 15000)
  if (!clusters.length) return <Page title="Overview"><Empty title="No cluster is registered">An administrator can register one under Settings.</Empty></Page>
  const talkers = (data?.topTalkers ?? []).slice(0, 5), most = Math.max(1, ...talkers.map(t => Number(t.count)))
  return <Page title="Overview" wide actions={<Segments label="Period" value={since} onChange={setSince} options={periods} />}>
    <Problem>{error}</Problem>
    {!data ? !error && <Loading /> : <>
      <div className="split even"><Chart data={data} since={since} /><Waiting pending={data.pendingRequests ?? 0} /></div>
      <div className="split">
        <section className="wide col" aria-label="Busiest workloads"><h2>Busiest workloads</h2>{!talkers.length ? <p className="muted">No connections in this period.</p> : <div className="scroll"><table className="t w560"><thead><tr><th scope="col" style={{ width: '42%' }}>Workload</th><th scope="col" style={{ width: '16%' }}>Cluster</th><th scope="col" style={{ width: '28%' }}>Connections</th><th scope="col">Stopped</th></tr></thead>
          <tbody>{talkers.map((t, i) => <tr key={i}><th scope="row" className="mono name">{workload(t.workload, t.namespace)}</th><td>{t.cluster}</td>
            <td><div className="row"><span className="num" style={{ width: 62 }}>{count(t.count)}</span><span aria-hidden="true" className="meter"><i style={{ width: `${(Number(t.count) / most) * 100}%` }} /></span></div></td><td className="num">{count(t.stopped)}</td></tr>)}</tbody></table></div>}</section>
        <section className="narrow col" aria-label="Agents"><div className="between"><h2>Agents</h2><Link to="/settings#clusters">All agents</Link></div>
          {!data.clusters?.length ? <p className="muted">Shown to people with a role for a whole cluster.</p> : <ul className="lines agents">{data.clusters.map(c => {
            const silent = (c.agentList ?? []).filter(a => a.silent), shown = (c.agentList ?? []).slice(0, 48)
            return <li key={c.cluster}><div className="between"><strong>{c.cluster}</strong><span>{agentsText(c)}</span></div>
              <div className="nodes" aria-hidden="true">{[...shown].reverse().map((a, i) => <i key={i} className={a.silent ? 'silent' : undefined} title={a.name} />)}</div>
              {silent.length > 0 && <span className="small warn">{silent[0].name} last reported {sinceText(silent[0].lastSeen)}{silent.length > 1 && `, and ${count(Number(c.agentsSilent) - 1)} more`}</span>}
              {!!c.podsFailed && <span className="small warn">{upper(many(c.podsFailed, 'pod'))} without protection</span>}</li>
          })}</ul>}</section>
      </div></>}
  </Page>
}
