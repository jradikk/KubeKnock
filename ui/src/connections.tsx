import { useEffect, useRef, useState } from 'react'
import type { Connection, Direction, Rule, Verdict } from './api'
import { Choice, Empty, Field, Glyph, Hidden, Loading, Page, Problem, When, can, count, directionName, peerDetail, peerText, periods, portText, useApp, useData, verdicts, workload } from './lib'

const builtin = (id?: string) => id?.startsWith('builtin/')
export const builtinName: Record<string, string> = { 'cluster-dns': 'Cluster DNS', 'health-probe': 'Health checks', loopback: 'Inside a pod' }

const ruleFor = (c: Connection): Rule => ({
  name: `${workload(c.workload)} ${directionName(c.direction)} ${peerText(c.peer)}`,
  scope: { cluster: c.cluster, namespace: c.namespace, workload: c.workload }, direction: c.direction, peer: c.peer, ports: [{ protocol: c.protocol, port: c.port }], action: 'ACTION_ALLOW',
})

// verdictNow says what the rules of now would do in restrictive mode.
function verdictNow(c: Connection): [string, string] {
  if (builtin(c.currentRuleId)) return ['Allow', `Built-in: ${builtinName[c.currentRuleId!.slice(8)] ?? c.currentRuleId!.slice(8)}`]
  if (c.currentAction === 'ACTION_ALLOW') return ['Allow', c.currentRuleName || 'A rule']
  if (c.currentAction === 'ACTION_DENY') return ['Deny', c.currentRuleName || 'A rule']
  return c.peer ? ['Hold', 'No rule covers it'] : ['', '']
}

export function Connections() {
  const { me, cluster, go } = useApp()
  const start = new URLSearchParams(location.search)
  const [since, setSince] = useState<string>('86400s')
  const [verdict, setVerdict] = useState<Verdict | ''>('')
  const [direction, setDirection] = useState<Direction | ''>('')
  const [namespace, setNamespace] = useState(start.get('namespace') ?? '')
  const [name, setName] = useState(start.get('workload') ?? '')
  const [search, setSearch] = useState(name)
  const [blocked, setBlocked] = useState(false)
  // Ask the server only when the typing pauses.
  useEffect(() => { const t = setTimeout(() => setSearch(name.trim()), 250); return () => clearTimeout(t) }, [name])
  const { data, error } = useData<{ connections?: Connection[]; more?: boolean }>('connections', { cluster, since, verdict, direction, namespace, workload: search, blockedIfRestrictive: blocked, limit: 500 }, 15000)
  // The unfiltered list gives the total and the namespaces to choose from.
  const all = useData<{ connections?: Connection[]; more?: boolean }>('connections', { cluster, since, limit: 5000 }, 60000)
  const seen = useRef(new Set(namespace ? [namespace] : []))
  for (const c of all.data?.connections ?? []) if (c.namespace) seen.current.add(c.namespace)
  const list = data?.connections ?? [], total = Math.max(all.data?.connections?.length ?? 0, list.length)
  return <Page title="Connections" intro="What your workloads connect to, what happened, and what today’s rules would do with the same connection.">
    <div className="col">
      <div className="filters">
        <Field label="Namespace"><Choice value={namespace} onChange={setNamespace} options={[['', 'All namespaces'], ...[...seen.current].sort().map(n => [n, n] as const)]} /></Field>
        <Field label="Workload"><input type="search" placeholder="Name of a workload" value={name} onChange={e => setName(e.target.value)} /></Field>
        <label className="check"><input type="checkbox" checked={blocked} onChange={e => setBlocked(e.target.checked)} />Only what restrictive mode would block</label>
        <span role="status" className="muted small shown">{data && all.data && `${count(list.length)}${data.more ? '+' : ''} of ${count(total)}${all.data.more ? '+' : ''} shown`}</span>
      </div>
      <details><summary>More filters</summary><div className="filters">
        <Field label="Period"><Choice value={since} onChange={setSince} options={periods} /></Field>
        <Field label="Result"><Choice value={verdict} onChange={setVerdict} options={[['', 'All results'], ...verdicts.map(v => [v.id, v.label] as const)]} /></Field>
        <Field label="Direction"><Choice value={direction} onChange={setDirection} options={[['', 'Both directions'], ['DIRECTION_EGRESS', 'Outgoing'], ['DIRECTION_INGRESS', 'Incoming']]} /></Field>
      </div></details>
    </div>
    <Problem>{error}</Problem>
    {!data ? !error && <Loading /> : !list.length ? <Empty title="No connections match">Try another namespace or clear the workload name.</Empty>
      : <div className="scroll"><table className="t w980"><thead><tr><th scope="col" style={{ width: '19%' }}>Workload</th><th scope="col" style={{ width: '21.8%' }}>Result</th><th scope="col">Destination</th><th scope="col" style={{ width: '8%' }}>Attempts</th><th scope="col" style={{ width: '18.8%' }}>Today’s rules would</th><th scope="col" style={{ width: 120 }}><Hidden>Create a rule</Hidden></th></tr></thead>
        <tbody>{list.map((c, i) => {
          const v = verdicts.find(v => v.id === c.verdict), [now, why] = verdictNow(c), detail = peerDetail(c.peer, c.lastPeer)
          return <tr key={i}>
            <th scope="row"><div className="mono name">{workload(c.workload, c.namespace)}</div><div className="muted small">{c.cluster}</div></th>
            <td>{v && <div className="result"><Glyph look={v.look} /><span>{v.label}</span></div>}</td>
            <td title={detail || undefined}><span className="mono">{c.direction === 'DIRECTION_INGRESS' && 'from '}{peerText(c.peer)}{c.peer && <span className="muted">:{portText(c)}</span>}</span></td>
            <td className="num"><div>{count(c.count)}</div><div className="muted small"><When t={c.lastSeen} /></div></td>
            <td><strong>{now}</strong><div className="muted small">{why}</div></td>
            <td className="end">{now === 'Hold' && can(me, 'ROLE_EDITOR', c.cluster, c.namespace) && <button type="button" className="compact" aria-label={`Create rule for ${workload(c.workload, c.namespace)} ${directionName(c.direction)} ${peerText(c.peer)}`} onClick={() => go('/rules', { draft: ruleFor(c) })}>Create rule</button>}</td>
          </tr>
        })}</tbody></table>{data.more && <p className="muted small">There are more. Use the filters to narrow the list.</p>}</div>}
  </Page>
}
