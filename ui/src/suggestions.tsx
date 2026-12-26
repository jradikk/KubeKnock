import { useState } from 'react'
import { call, type Rule, type Suggestion, type WorkloadInfo } from './api'
import { Ago, Choice, Empty, Loading, Page, Problem, can, count, directionName, peerKind, peerText, periods, portsText, useAction, useApp, useData, workload } from './lib'
import { RuleEditor } from './rules'

export function Suggestions() {
  const { me, clusters, cluster } = useApp()
  const where = cluster || (clusters.length === 1 ? clusters[0].name : '')
  const [namespace, setNamespace] = useState(new URLSearchParams(location.search).get('namespace') ?? '')
  const [since, setSince] = useState('604800s')
  const [skipped, setSkipped] = useState<Set<string>>(new Set())
  const [edit, setEdit] = useState<Rule>()
  const act = useAction()
  const wl = useData<{ workloads?: WorkloadInfo[] }>(where ? `clusters/${encodeURIComponent(where)}/workloads` : null)
  const { data, error, reload } = useData<{ suggestions?: Suggestion[]; more?: boolean }>(where && namespace ? 'suggestions' : null, { cluster: where, namespace, since })
  const names = [...new Set([...(wl.data?.workloads ?? []).map(w => w.namespace!), ...(namespace ? [namespace] : [])])].sort()
  const list = data?.suggestions ?? []
  const chosen = list.filter(s => !skipped.has(s.rule!.name!))
  const editor = can(me, 'ROLE_EDITOR', where, namespace)
  const save = async () => {
    await act.run(async () => { for (const s of chosen) await call('POST', 'rules', {}, { rule: s.rule, comment: 'From a suggestion' }) })
    reload()
  }
  return <Page title="Suggestions" intro="Draft rules for traffic that passed without a rule. Nothing is saved until you do it.">
    <div className="filters">
      <Choice label="Namespace" value={namespace} onChange={n => { setNamespace(n); setSkipped(new Set()) }} options={[['', 'Choose a namespace'], ...names.map(n => [n, n] as [string, string])]} />
      <Choice label="Period" value={since} onChange={setSince} options={periods} />
    </div>
    <Problem>{error ?? wl.error ?? act.error}</Problem>
    {!where ? <Empty title="Choose a cluster">Suggestions are made for one cluster at a time.</Empty> : !namespace ? <Empty title="Choose a namespace" /> : !data ? !error && <Loading />
      : !list.length ? <Empty title="Nothing to suggest">Rules cover everything that passed in this period.</Empty> : <>
        <p>Check each one: a rule also allows what should not have happened.{data.more && ' There was more traffic than could be read. Come back after saving these.'}</p>
        <table><thead><tr><th><span className="hidden">Select</span></th><th>Workload</th><th>Connection</th><th>Ports</th><th className="num">Connections</th><th>Last seen</th><th><span className="hidden">Actions</span></th></tr></thead><tbody>{list.map(({ rule: r, connections, lastSeen }) => <tr key={r!.name}>
          <td><input type="checkbox" aria-label={`Select ${r!.name}`} checked={!skipped.has(r!.name!)} onChange={() => setSkipped(s => { const n = new Set(s); if (!n.delete(r!.name!)) n.add(r!.name!); return n })} /></td>
          <td><b>{workload(r!.scope?.workload)}</b><small>{r!.scope?.workload?.kind}</small></td><td><span className="muted">{directionName(r!.direction)}</span> <b>{peerText(r!.peer)}</b><small>{peerKind(r!.peer)}</small></td>
          <td>{portsText(r!.ports)}</td><td className="num">{count(connections)}</td><td><Ago t={lastSeen} /></td><td>{editor && <button onClick={() => setEdit(r)}>Edit and save</button>}</td>
        </tr>)}</tbody></table>
        {editor && <footer className="bottom"><button className="primary" disabled={act.busy || !chosen.length} onClick={save}>Save {chosen.length} {chosen.length === 1 ? 'rule' : 'rules'}</button></footer>}</>}
    {edit && <RuleEditor rule={edit} onClose={() => setEdit(undefined)} onSaved={() => { setEdit(undefined); reload() }} />}
  </Page>
}
