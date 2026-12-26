import { useState } from 'react'
import type { Overview } from './api'
import { Choice, Empty, Loading, Page, Problem, count, periods, useApp, useData, verdicts, workload } from './lib'

const hour = 3600_000
const W = 960, H = 200, left = 52, bottom = 22, top = 8

// niceMax rounds up to 1, 2 or 5 times a power of ten.
function niceMax(n: number) {
  const p = 10 ** Math.floor(Math.log10(Math.max(n, 1)))
  return [1, 2, 5, 10].map(m => m * p).find(m => m >= n)!
}
const short = (n: number) => (n >= 1e6 ? `${n / 1e6}M` : n >= 1e4 ? `${n / 1e3}K` : n.toLocaleString('en'))

function Chart({ data, since }: { data: Overview; since: string }) {
  const [at, setAt] = useState<number>()
  const hours = parseInt(since) / 3600
  const step = hours > 168 ? 24 : hours > 48 ? 6 : 1 // hours in one column
  const end = Math.floor(Date.now() / hour) + 1, n = Math.ceil(hours / step) + 1, first = end - n * step
  const cols = Array.from({ length: n }, (_, i) => ({ t: (first + i * step) * hour, v: verdicts.map(() => 0) }))
  for (const h of data.hours ?? []) {
    const c = cols[Math.floor((Date.parse(h.hour!) / hour - first) / step)], k = verdicts.findIndex(v => v.id === h.verdict)
    if (c && k >= 0) c.v[k] += Number(h.count)
  }
  const sum = (v: number[]) => v.reduce((a, b) => a + b, 0)
  const max = niceMax(Math.max(...cols.map(c => sum(c.v)))), band = (W - left) / n, width = Math.min(24, Math.max(2, band - 2)), scale = (H - top - bottom) / max
  const label = (t: number) => new Date(t).toLocaleString('en-GB', step > 1 ? { day: 'numeric', month: 'short' } : { hour: '2-digit', minute: '2-digit' })
  const every = Math.ceil(n / 8)
  return <figure>
    <figcaption>Connections {step === 1 ? 'per hour' : step === 24 ? 'per day' : 'per 6 hours'}</figcaption>
    <ul className="legend">{verdicts.map(v => <li key={v.id}><i className={`dot ${v.css}`} />{v.label}</li>)}</ul>
    <div className="chart" onMouseLeave={() => setAt(undefined)}>
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Connections over time. The same numbers are in the table below.">
        {[0, 0.5, 1].map(f => { const y = H - bottom - f * max * scale; return max * f % 1 === 0 && <g key={f}><line className="gridline" x1={left} x2={W} y1={y} y2={y} /><text x={left - 8} y={y + 4} textAnchor="end">{short(max * f)}</text></g> })}
        {cols.map((c, i) => {
          let y = H - bottom
          const x = left + i * band + (band - width) / 2, last = c.v.findLastIndex(v => v > 0)
          return <g key={c.t} onMouseEnter={() => setAt(i)}>
            <rect className={i === at ? 'band on' : 'band'} x={left + i * band} y={top} width={band} height={H - top - bottom} />
            {c.v.map((v, k) => {
              if (!v) return null
              const h = Math.max(1, v * scale - (k === last ? 0 : 2)), r = k === last ? Math.min(4, h, width / 2) : 0
              y -= Math.max(1, v * scale)
              const y0 = y + Math.max(1, v * scale) - h
              return <path key={k} className={verdicts[k].css} d={`M${x} ${y0 + h}V${y0 + r}q0 ${-r} ${r} ${-r}h${width - 2 * r}q${r} 0 ${r} ${r}V${y0 + h}z`} />
            })}
            {i % every === 0 && <text x={left + (i + 0.5) * band} y={H - 6} textAnchor="middle">{label(c.t)}</text>}
          </g>
        })}
      </svg>
      {at !== undefined && <div className={`tooltip ${at > n / 2 ? 'flip' : ''}`}>
        <b>{new Date(cols[at].t).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' })}</b>{verdicts.map((v, k) => <span key={v.id}><i className={`dot ${v.css}`} />{v.label}<b>{count(cols[at].v[k])}</b></span>)}</div>}
    </div>
    <details><summary>Show as a table</summary><div className="scroll"><table><thead><tr><th>From</th>{verdicts.map(v => <th key={v.id} className="num">{v.label}</th>)}</tr></thead>
      <tbody>{cols.filter(c => sum(c.v)).map(c => <tr key={c.t}><td>{new Date(c.t).toLocaleString('en-GB')}</td>{c.v.map((v, k) => <td key={k} className="num">{count(v)}</td>)}</tr>)}</tbody></table></div></details>
  </figure>
}

export function OverviewPage() {
  const { cluster, clusters, go } = useApp()
  const [since, setSince] = useState('86400s')
  const { data, error } = useData<Overview>('overview', { cluster, since }, 15000)
  if (!clusters.length) return <Page title="Overview"><Empty title="No cluster is registered">An administrator can register one under Settings.</Empty></Page>
  return <Page title="Overview">
    <div className="filters"><Choice label="Period" value={since} onChange={setSince} options={periods} /></div>
    <Problem>{error}</Problem>
    {!data ? !error && <Loading /> : <>
      <dl className="tiles">
        {verdicts.map(v => <div key={v.id}><dt><i className={`dot ${v.css}`} />{v.label}</dt><dd>{count(data.totals?.find(t => t.verdict === v.id)?.count)}</dd></div>)}
        <div><dt>Waiting for approval</dt><dd><a href="/approvals" onClick={e => { e.preventDefault(); go('/approvals') }}>{count(data.pendingRequests)}</a></dd></div>
      </dl>
      <Chart data={data} since={since} />
      <div className="halves">
        <section><h2>Top talkers</h2>{!data.topTalkers?.length ? <p className="muted">No connections in this period.</p> : <table><thead><tr><th>Workload</th><th className="num">Connections</th></tr></thead><tbody>{data.topTalkers.map((t, i) =>
          <tr key={i}><td><b>{workload(t.workload, t.namespace)}</b><small>{t.workload?.kind}{!cluster && ` in ${t.cluster}`}</small></td><td className="num">{count(t.count)}</td></tr>)}</tbody></table>}</section>
        <section><h2>Agents</h2>{!data.clusters?.length ? <p className="muted">Shown to those with a role for a whole cluster.</p> : <table><thead><tr><th>Cluster</th><th>Agents</th><th className="num">Protected pods</th><th>State</th></tr></thead><tbody>{data.clusters.map(c =>
          <tr key={c.cluster}><td><b>{c.cluster}</b></td><td>{c.agents ?? 0}</td><td className="num">{count(c.podsProtected)}</td><td>{!c.agents ? <span className="tag warn">⚠ No agent</span> : <>
            {!!c.agentsSilent && <span className="tag warn">⚠ {c.agentsSilent} silent</span>}{!!c.podsFailed && <span className="tag warn">⚠ {c.podsFailed} pods failed</span>}{!c.agentsSilent && !c.podsFailed && <span className="tag good">✓ Healthy</span>}</>}</td></tr>)}</tbody></table>}</section>
      </div></>}
  </Page>
}
