import { useState, type FormEvent } from 'react'
import { call, get, type Agent, type AuditEntry, type Cluster, type ExemptionSetting, type Grant, type Role } from './api'
import { Ago, Choice, Confirm, Dialog, Empty, Field, Loading, Page, Problem, can, time, useAction, useApp, useData, workload } from './lib'

const roles: [Role, string][] = [['ROLE_VIEWER', 'Viewer'], ['ROLE_APPROVER', 'Approver'], ['ROLE_EDITOR', 'Editor'], ['ROLE_ADMIN', 'Admin']]
const place = (x: { cluster?: string; namespace?: string }) => `${x.cluster || 'All clusters'}${x.namespace ? ` / ${x.namespace}` : ''}`

function ClusterEditor({ cluster, onClose, onDone }: { cluster?: Cluster; onClose: () => void; onDone: () => void }) {
  const [c, setC] = useState<Cluster>(cluster ?? { name: '', issuer: 'https://kubernetes.default.svc.cluster.local', jwks: '', agentNamespace: 'kubeknock', agentServiceAccount: 'kubeknock-agent', controllerServiceAccount: 'kubeknock-agent-controller' })
  const act = useAction()
  const set = (k: keyof Cluster) => (e: { target: { value: string } }) => setC({ ...c, [k]: e.target.value })
  const save = async (e: FormEvent) => { e.preventDefault(); if (await act.run(() => call('PUT', `clusters/${encodeURIComponent(c.name)}`, {}, { cluster: c }))) onDone() }
  return <Dialog title={cluster ? `Cluster ${cluster.name}` : 'Register a cluster'} onClose={onClose} wide><form onSubmit={save}>
    <div className="grid"><Field label="Name"><input value={c.name} onChange={set('name')} required disabled={!!cluster} /></Field><Field label="Token issuer" hint="kubectl get --raw /.well-known/openid-configuration"><input value={c.issuer} onChange={set('issuer')} required /></Field>
      <Field label="Namespace of the agents"><input value={c.agentNamespace} onChange={set('agentNamespace')} required /></Field><Field label="Account of the agents"><input value={c.agentServiceAccount} onChange={set('agentServiceAccount')} required /></Field><Field label="Account of the controller"><input value={c.controllerServiceAccount} onChange={set('controllerServiceAccount')} required /></Field></div>
    <Field label="Public keys (JWKS)" hint="kubectl get --raw /openid/v1/jwks"><textarea rows={6} spellCheck={false} value={c.jwks} onChange={set('jwks')} required /></Field>
    <Problem>{act.error}</Problem><footer><button type="button" onClick={onClose}>Cancel</button><button className="primary" disabled={act.busy}>Save cluster</button></footer>
  </form></Dialog>
}

function Agents({ cluster, onClose }: { cluster: Cluster; onClose: () => void }) {
  const { me } = useApp()
  const { data, error } = useData<{ agents?: Agent[] }>(`clusters/${encodeURIComponent(cluster.name)}/agents`, {}, 5000)
  const [revoke, setRevoke] = useState<Agent>()
  return <Dialog title={`Agents of ${cluster.name}`} onClose={onClose} wide><Problem>{error}</Problem>{!data ? !error && <Loading /> : !data.agents?.length ? <Empty title="No agent has connected yet" /> : <table><thead><tr><th>Agent</th><th>Version</th><th className="num">Protected</th><th className="num">Failed</th><th className="num">Rules restored</th><th>Last seen</th><th><span className="hidden">Actions</span></th></tr></thead>
    <tbody>{data.agents.map(a => <tr key={a.identity}><td>{a.identity}</td><td>{a.version}</td><td className="num">{a.podsProtected}</td><td className="num">{a.podsFailed}</td><td className="num">{a.rulesRestored}</td><td><Ago t={a.lastSeen} /></td><td>{can(me, 'ROLE_ADMIN', cluster.name) && <button className="danger" onClick={() => setRevoke(a)}>Revoke</button>}</td></tr>)}</tbody></table>}
    {revoke && <Confirm title="Revoke the certificates?" action="Revoke" danger onClose={() => setRevoke(undefined)} onConfirm={comment => call('POST', `clusters/${encodeURIComponent(cluster.name)}/revoke`, {}, { identity: revoke.identity, comment })}><p>{revoke.identity} must enrol again. Rules that it already has stay in force.</p></Confirm>}
  </Dialog>
}

function Clusters() {
  const { me, clusters, reloadClusters } = useApp()
  const [open, setOpen] = useState<{ what: 'edit' | 'agents' | 'delete'; cluster?: Cluster }>()
  const done = () => { setOpen(undefined); reloadClusters() }
  return <section aria-label="Clusters"><header className="section"><h2>Clusters</h2>{can(me, 'ROLE_ADMIN') && <button onClick={() => setOpen({ what: 'edit' })}>Register a cluster</button>}</header>
    {!clusters.length ? <Empty title="No clusters yet" /> : <table><thead><tr><th>Name</th><th>Token issuer</th><th><span className="hidden">Actions</span></th></tr></thead><tbody>{clusters.map(c => <tr key={c.name}><td><b>{c.name}</b></td><td>{c.issuer}</td><td className="buttons"><button onClick={() => setOpen({ what: 'agents', cluster: c })}>Agents</button>
      {can(me, 'ROLE_ADMIN', c.name) && <><button onClick={() => setOpen({ what: 'edit', cluster: c })}>Edit</button><button className="danger" onClick={() => setOpen({ what: 'delete', cluster: c })}>Remove</button></>}</td></tr>)}</tbody></table>}
    {open?.what === 'edit' && <ClusterEditor cluster={open.cluster} onClose={() => setOpen(undefined)} onDone={done} />}
    {open?.what === 'agents' && <Agents cluster={open.cluster!} onClose={() => setOpen(undefined)} />}
    {open?.what === 'delete' && <Confirm title={`Remove ${open.cluster!.name}?`} action="Remove cluster" danger onClose={() => setOpen(undefined)} onConfirm={async comment => { await call('DELETE', `clusters/${encodeURIComponent(open.cluster!.name)}`, { comment }); reloadClusters() }}>
      <p>Its requests, statistics and inventory are deleted. The agents keep the rules that they have, but get no new ones.</p></Confirm>}
  </section>
}

function Access() {
  const { clusters } = useApp()
  const { data, error, reload } = useData<{ grants?: Grant[] }>('grants')
  const [kind, setKind] = useState<'group' | 'user'>('group')
  const [name, setName] = useState('')
  const [role, setRole] = useState<Role>('ROLE_VIEWER')
  const [cluster, setCluster] = useState('')
  const [namespace, setNamespace] = useState('')
  const act = useAction()
  const add = async (e: FormEvent) => { e.preventDefault(); if (await act.run(() => call('PUT', 'grants', {}, { grant: { [kind]: name.trim(), role, cluster, namespace: namespace.trim() } }))) { setName(''); reload() } }
  const remove = async (g: Grant) => { await act.run(() => call('PUT', 'grants', {}, { grant: g, remove: true })); reload() }
  return <section aria-label="Access"><header className="section"><h2>Access</h2></header><p className="muted">Names are those that your identity provider sends. Without a role, nobody sees anything.</p>
    <form className="filters" onSubmit={add}><Choice label="Kind" value={kind} onChange={setKind} options={[['group', 'Group'], ['user', 'User']]} /><input aria-label="Name" placeholder="Name" value={name} onChange={e => setName(e.target.value)} required /><Choice label="Role" value={role} onChange={setRole} options={roles} />
      <Choice label="Cluster of the role" value={cluster} onChange={setCluster} options={[['', 'All clusters'], ...clusters.map(c => [c.name, c.name] as [string, string])]} /><input aria-label="Namespace of the role" placeholder="All namespaces" value={namespace} onChange={e => setNamespace(e.target.value)} /><button disabled={act.busy}>Give the role</button></form>
    <Problem>{error ?? act.error}</Problem>
    {!!data?.grants?.length && <table><thead><tr><th>Who</th><th>Role</th><th>Where</th><th><span className="hidden">Actions</span></th></tr></thead><tbody>{data.grants.map((g, i) => <tr key={i}><td><b>{g.user || g.group}</b><small>{g.user ? 'User' : 'Group'}</small></td><td>{roles.find(r => r[0] === g.role)?.[1]}</td><td>{place(g)}</td><td><button className="danger" disabled={act.busy} onClick={() => remove(g)}>Remove</button></td></tr>)}</tbody></table>}
  </section>
}

function Exemptions() {
  const { clusters, cluster } = useApp()
  const { data, error, reload } = useData<{ builtin?: { name?: string; description?: string }[]; settings?: ExemptionSetting[] }>('exemptions', { cluster })
  const [name, setName] = useState('')
  const [enabled, setEnabled] = useState<'off' | 'on'>('off')
  const [where, setWhere] = useState(cluster)
  const [namespace, setNamespace] = useState('')
  const act = useAction()
  const put = async (setting: ExemptionSetting, remove = false) => { await act.run(() => call('PUT', 'exemptions', {}, { setting, remove })); reload() }
  const names = (data?.builtin ?? []).map(b => [b.name!, b.name!] as [string, string])
  return <section aria-label="Built-in rules"><header className="section"><h2>Built-in rules</h2></header><p className="muted">Always allowed, unless you switch them off for a place. The same traffic then needs a rule.</p>
    <Problem>{error ?? act.error}</Problem>
    {data && <><ul>{data.builtin?.map(b => <li key={b.name}><b>{b.name}</b>: {b.description}</li>)}</ul>
      <form className="filters" onSubmit={e => { e.preventDefault(); put({ exemption: name || names[0][0], cluster: where, namespace: namespace.trim(), enabled: enabled === 'on' }) }}><Choice label="Built-in rule" value={name || names[0]?.[0] || ''} onChange={setName} options={names} /><Choice label="Switch" value={enabled} onChange={setEnabled} options={[['off', 'Off'], ['on', 'On']]} />
        <Choice label="Cluster of the setting" value={where} onChange={setWhere} options={[['', 'All clusters'], ...clusters.map(c => [c.name, c.name] as [string, string])]} /><input aria-label="Namespace of the setting" placeholder="All namespaces" value={namespace} onChange={e => setNamespace(e.target.value)} /><button disabled={act.busy}>Save</button></form>
      {!!data.settings?.length && <table><tbody>{data.settings.map((s, i) => <tr key={i}><td><b>{s.exemption}</b></td><td>{s.enabled ? 'On' : 'Off'}</td><td>{place(s)}{s.workload && ` / ${workload(s.workload)}`}</td><td><button disabled={act.busy} onClick={() => put(s, true)}>Remove</button></td></tr>)}</tbody></table>}</>}
  </section>
}

function Audit() {
  const [entries, setEntries] = useState<AuditEntry[]>()
  const [end, setEnd] = useState(false)
  const act = useAction()
  const more = () => act.run(async () => {
    const { entries: l = [] } = await get<{ entries?: AuditEntry[] }>('audit', { before: entries?.at(-1)?.id, limit: 50 })
    setEntries([...(entries ?? []), ...l])
    setEnd(l.length < 50)
  })
  return <section aria-label="Audit log"><header className="section"><h2>Audit log</h2>{!entries && <button onClick={more} disabled={act.busy}>Show</button>}</header><Problem>{act.error}</Problem>
    {entries && <table><thead><tr><th>When</th><th>Who</th><th>What</th><th>Where</th><th>Details</th></tr></thead><tbody>{entries.map(e => <tr key={e.id}><td>{time(e.at)}</td><td>{e.actor}</td><td>{e.action}</td><td>{e.target}</td><td><small>{Object.entries(e.detail ?? {}).filter(([, v]) => v !== '').map(([k, v]) => `${k}: ${v}`).join(', ')}</small></td></tr>)}</tbody></table>}
    {entries && !end && <button onClick={more} disabled={act.busy}>Show older entries</button>}
  </section>
}

export function Settings() {
  const { me } = useApp()
  const admin = me.grants?.some(g => g.role === 'ROLE_ADMIN')
  return <Page title="Settings"><Clusters />{admin && <><Access /><Exemptions /></>}{can(me, 'ROLE_ADMIN') && <Audit />}</Page>
}
