import { useMemo, useState } from 'react'
import { call, type Connection, type Mode, type ModeSetting, type WorkloadInfo } from './api'
import { Choice, Confirm, Empty, Loading, Page, Problem, VerdictTag, can, count, directionName, peerText, protocolName, useApp, useData, workload } from './lib'

const modeName = (m?: Mode) => (m === 'MODE_RESTRICTIVE' ? 'Restrictive' : m === 'MODE_PERMISSIVE' ? 'Permissive' : 'Not set')
const same = (a: ModeSetting, b: ModeSetting) => (a.cluster ?? '') === (b.cluster ?? '') && (a.namespace ?? '') === (b.namespace ?? '') && a.workload?.kind === b.workload?.kind && a.workload?.name === b.workload?.name

// ChangeMode shows first what restrictive mode would have blocked.
function ChangeMode({ to, current, onClose, onDone }: { to: ModeSetting; current?: Mode; onClose: () => void; onDone: () => void }) {
  const [mode, setMode] = useState<Mode>(current === 'MODE_RESTRICTIVE' ? 'MODE_PERMISSIVE' : 'MODE_RESTRICTIVE')
  const { data, error } = useData<{ connections?: Connection[]; more?: boolean }>(mode === 'MODE_RESTRICTIVE' ? 'connections' : null, { cluster: to.cluster, namespace: to.namespace, workload: to.workload?.name, since: '604800s', blockedIfRestrictive: true, limit: 200 })
  // What is denied or held today stays so.
  const list = (data?.connections ?? []).filter(c => c.verdict !== 'VERDICT_DENIED' && c.verdict !== 'VERDICT_HELD').filter(c => !to.workload || (c.workload?.name === to.workload.name && c.workload?.kind === to.workload.kind))
  const target = to.workload ? workload(to.workload, to.namespace) : to.namespace ? `namespace ${to.namespace}` : `cluster ${to.cluster}`
  return <Confirm title={`Mode of ${target}`} action={mode === 'MODE_UNSPECIFIED' ? 'Remove the setting' : `Set to ${modeName(mode).toLowerCase()}`} danger={mode === 'MODE_RESTRICTIVE' && list.length > 0} onClose={onClose}
    onConfirm={async comment => { await call('PUT', 'modes', {}, { mode: { ...to, mode }, comment }); onDone() }}>
    <Choice label="Mode" value={mode} onChange={setMode} options={[['MODE_RESTRICTIVE', 'Restrictive: only what rules allow'], ['MODE_PERMISSIVE', 'Permissive: allow and record'], ['MODE_UNSPECIFIED', 'Not set: use the wider setting']]} />
    {mode === 'MODE_RESTRICTIVE' && <><Problem>{error}</Problem>{!data ? !error && <Loading /> : !list.length ? <p>The rules cover every connection of the last 7 days.</p>
      : <><p><b>{list.length === 1 && !data.more ? 'One kind of connection' : `${list.length}${data.more ? ' or more' : ''} kinds of connections`}</b> of the last 7 days would have been held or blocked:</p>
        <div className="scroll"><table><tbody>{list.map((c, i) => <tr key={i}><td>{workload(c.workload, to.namespace ? undefined : c.namespace)}</td><td>{directionName(c.direction)} <b>{peerText(c.peer)}</b></td><td>{c.peer ? `${protocolName(c.protocol)} ${c.port}` : ''}</td><td><VerdictTag v={c.verdict} /></td><td className="num">{count(c.count)}</td></tr>)}</tbody></table></div></>}</>}
  </Confirm>
}

export function Workloads() {
  const { me, clusters, cluster, go } = useApp()
  const where = cluster || (clusters.length === 1 ? clusters[0].name : '')
  const [filter, setFilter] = useState('')
  const [change, setChange] = useState<{ to: ModeSetting; current?: Mode }>()
  const { data, error, reload } = useData<{ workloads?: WorkloadInfo[] }>(where ? `clusters/${encodeURIComponent(where)}/workloads` : null, {}, 5000)
  const modes = useData<{ modes?: ModeSetting[] }>(where ? 'modes' : null, { cluster: where }, 5000)
  const groups = useMemo(() => {
    const f = filter.trim().toLowerCase(), m = new Map<string, WorkloadInfo[]>()
    for (const w of data?.workloads ?? []) if (!f || workload(w.workload, w.namespace).toLowerCase().includes(f)) m.set(w.namespace!, [...(m.get(w.namespace!) ?? []), w])
    return [...m].sort(([a], [b]) => a.localeCompare(b))
  }, [data, filter])
  const setting = (t: ModeSetting) => modes.data?.modes?.find(m => same(m, t))?.mode
  if (!where) return <Page title="Workloads"><Empty title="Choose a cluster">Workloads are shown for one cluster at a time.</Empty></Page>
  return <Page title="Workloads" intro={`Mode of the cluster ${where}: ${modeName(setting({ cluster: where }))}`} actions={can(me, 'ROLE_ADMIN', where) && <button onClick={() => setChange({ to: { cluster: where }, current: setting({ cluster: where }) })}>Mode of the cluster</button>}>
    <div className="filters"><input type="search" aria-label="Filter" placeholder="Filter by name" value={filter} onChange={e => setFilter(e.target.value)} /></div>
    <Problem>{error ?? modes.error}</Problem>
    {!data ? !error && <Loading /> : !groups.length && <Empty title="No workloads">The controller of this cluster has not reported any.</Empty>}
    {groups.map(([ns, list]) => <section key={ns} aria-label={`Namespace ${ns}`}>
      <header className="section"><h2>{ns}</h2><span className="muted">Mode: {modeName(setting({ cluster: where, namespace: ns }))}</span>
        <button onClick={() => go(`/suggestions?namespace=${encodeURIComponent(ns)}`)}>Suggest rules</button>
        {can(me, 'ROLE_ADMIN', where, ns) && <button onClick={() => setChange({ to: { cluster: where, namespace: ns }, current: setting({ cluster: where, namespace: ns }) })}>Mode of the namespace</button>}</header>
      <table><thead><tr><th>Workload</th><th>Mode</th><th>Agent</th><th>Protected pods</th><th>State</th><th><span className="hidden">Actions</span></th></tr></thead><tbody>{list.map(w => {
        const t = { cluster: where, namespace: ns, workload: w.workload }
        return <tr key={`${w.workload?.kind}/${w.workload?.name}`}><td><b>{workload(w.workload)}</b><small>{w.workload?.kind}</small></td><td>{modeName(w.mode)}</td>
          <td>{w.agentMode === 'daemonset' ? 'Node agent' : w.agentMode === 'sidecar' ? 'Sidecar' : 'None'}</td><td>{w.podsCovered ?? 0} of {w.pods ?? 0}</td>
          <td>{w.unenforceable ? <span className="tag warn">⚠ Cannot be protected: {w.unenforceable}</span> : (w.podsCovered ?? 0) < (w.pods ?? 0) && <span className="tag warn">⚠ Not all pods are protected</span>}
            {!!w.pendingRequests && <a className="tag warn" href="/approvals" onClick={e => { e.preventDefault(); go('/approvals') }}>⏳ Waiting for approval ({w.pendingRequests})</a>}</td>
          <td className="buttons"><button onClick={() => go(`/connections?namespace=${encodeURIComponent(ns)}&workload=${encodeURIComponent(w.workload?.name ?? '')}`)}>Connections</button>{!w.unenforceable && can(me, 'ROLE_ADMIN', where, ns) && <button onClick={() => setChange({ to: t, current: w.mode })}>Mode</button>}</td></tr>
      })}</tbody></table></section>)}
    {change && <ChangeMode {...change} onClose={() => setChange(undefined)} onDone={() => { reload(); modes.reload() }} />}
  </Page>
}
