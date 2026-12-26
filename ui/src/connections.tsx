import { useState } from 'react'
import type { Connection, Direction, Rule, Verdict } from './api'
import { Ago, Choice, Empty, Loading, Page, Problem, VerdictTag, can, count, directionName, peerDetail, peerKind, peerText, periods, protocolName, useApp, useData, verdicts, workload } from './lib'
import { RuleEditor } from './rules'

const builtin = (id?: string) => id?.startsWith('builtin/')

function ruleFor(c: Connection): Rule {
  return { scope: { cluster: c.cluster, namespace: c.namespace, workload: c.workload }, direction: c.direction, peer: c.peer, ports: [{ protocol: c.protocol, port: c.port }], action: 'ACTION_ALLOW' }
}

export function Connections() {
  const { me, cluster } = useApp()
  const start = new URLSearchParams(location.search)
  const [since, setSince] = useState(start.get('since') ?? '86400s')
  const [verdict, setVerdict] = useState<Verdict | ''>('')
  const [direction, setDirection] = useState<Direction | ''>('')
  const [namespace, setNamespace] = useState(start.get('namespace') ?? '')
  const [name, setName] = useState(start.get('workload') ?? '')
  const [blocked, setBlocked] = useState(start.get('blocked') === '1')
  const [draft, setDraft] = useState<Rule>()
  const { data, error, reload } = useData<{ connections?: Connection[]; more?: boolean }>('connections', { cluster, since, verdict, direction, namespace: namespace.trim(), workload: name.trim(), blockedIfRestrictive: blocked, limit: 500 }, 15000)
  return <Page title="Connections" intro="Counted per hour. Agents report every few seconds.">
    <div className="filters">
      <Choice label="Period" value={since} onChange={setSince} options={periods} />
      <Choice label="Result" value={verdict} onChange={setVerdict} options={[['', 'All results'], ...verdicts.map(v => [v.id, v.label] as [Verdict, string])]} />
      <Choice label="Direction" value={direction} onChange={setDirection} options={[['', 'Both directions'], ['DIRECTION_EGRESS', 'Outgoing'], ['DIRECTION_INGRESS', 'Incoming']]} />
      <input aria-label="Namespace" placeholder="Namespace" value={namespace} onChange={e => setNamespace(e.target.value)} />
      <input type="search" aria-label="Workload" placeholder="Workload" value={name} onChange={e => setName(e.target.value)} />
      <label className="check"><input type="checkbox" checked={blocked} onChange={e => setBlocked(e.target.checked)} />Only what restrictive mode would block</label>
    </div>
    <Problem>{error}</Problem>
    {!data ? !error && <Loading /> : !data.connections?.length ? <Empty title="No connections">Nothing matches these filters.</Empty>
      : <><table><thead><tr><th>Workload</th><th>Connection</th><th>Port</th><th>Result</th><th>With the rules of now</th><th className="num">Count</th><th>Last seen</th><th><span className="hidden">Actions</span></th></tr></thead>
        <tbody>{data.connections.map((c, i) => <tr key={i}>
          <td><b>{workload(c.workload, c.namespace)}</b><small>{c.workload?.kind}{!cluster && ` in ${c.cluster}`}</small></td>
          <td><span className="muted">{directionName(c.direction)}</span> <b>{peerText(c.peer)}</b><small>{[peerKind(c.peer), peerDetail(c.lastPeer)].filter(Boolean).join(' · ')}</small></td>
          <td>{c.peer ? `${protocolName(c.protocol)} ${c.port}` : ''}</td>
          <td><VerdictTag v={c.verdict} /></td>
          <td>{builtin(c.currentRuleId) ? `Built-in: ${c.currentRuleId!.slice(8)}` : c.currentAction === 'ACTION_ALLOW' ? 'Allowed by a rule' : c.currentAction === 'ACTION_DENY' ? 'Denied by a rule' : c.peer ? 'No rule' : ''}</td>
          <td className="num">{count(c.count)}</td><td><Ago t={c.lastSeen} /></td>
          <td>{c.peer && !builtin(c.ruleId) && can(me, 'ROLE_EDITOR', c.cluster, c.namespace) && <button onClick={() => setDraft(ruleFor(c))}>Create rule</button>}</td>
        </tr>)}</tbody></table>{data.more && <p className="muted">There are more. Use the filters to narrow the list.</p>}</>}
    {draft && <RuleEditor rule={draft} onClose={() => setDraft(undefined)} onSaved={() => { setDraft(undefined); reload() }} />}
  </Page>
}
