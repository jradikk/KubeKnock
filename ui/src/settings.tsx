import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { call, type Agent, type Alert, type AlertKind, type Alerts as AlertData, type Cluster, type ClusterHealth, type ConnectedApp, type Destination, type DestinationType, type ExemptionSetting, type Grant, type Overview, type Role, type WorkloadInfo } from './api'
import { AuditTable } from './audit'
import { builtinName } from './connections'
import { Choice, Confirm, Dialog, Empty, Field, Hidden, Loading, Note, Page, Problem, Segments, When, can, count, inText, person, useAction, useApp, useData, when, workload, type Options } from './lib'
import { agentsText } from './overview'
import { namesOne, parseScope } from './rulefields'
import { commonMode } from './workloads'

const roles: Options<Role> = [['ROLE_VIEWER', 'Viewer'], ['ROLE_APPROVER', 'Approver'], ['ROLE_EDITOR', 'Editor'], ['ROLE_ADMIN', 'Admin']]
const place = (x: { cluster?: string; namespace?: string }) => (x.namespace ? `${x.namespace} in ${x.cluster || 'all clusters'}` : x.cluster || 'All clusters')

function Section({ id, title, text, side, children }: { id: string; title: string; text: ReactNode; side?: ReactNode; children: ReactNode }) {
  return <section id={id} className="setting" aria-label={title}><div className="about"><h2>{title}</h2><p>{text}</p>{side}</div><div className="body">{children}</div></section>
}

// --- clusters and agents
function ClusterEditor({ cluster, onClose, onDone }: { cluster?: Cluster; onClose: () => void; onDone: () => void }) {
  const [c, setC] = useState<Cluster>(cluster ?? { name: '', issuer: 'https://kubernetes.default.svc.cluster.local', jwks: '', agentNamespace: 'kubeknock', agentServiceAccount: 'kubeknock-agent', controllerServiceAccount: 'kubeknock-agent-controller' })
  const act = useAction()
  const set = (k: keyof Cluster) => (e: { target: { value: string } }) => setC({ ...c, [k]: e.target.value })
  const save = async (e: FormEvent) => { e.preventDefault(); if (await act.run(() => call('PUT', `clusters/${encodeURIComponent(c.name)}`, {}, { cluster: c }))) onDone() }
  return <Dialog title={cluster ? `Cluster ${cluster.name}` : 'Register a cluster'} onClose={onClose}><form onSubmit={save}>
    <Field label="Cluster name"><input value={c.name} onChange={set('name')} required disabled={!!cluster} /></Field>
    <Field label="Token issuer" hint="In the output of: kubectl get --raw /.well-known/openid-configuration"><input value={c.issuer} onChange={set('issuer')} required /></Field>
    <Field label="Public keys" hint="The output of: kubectl get --raw /openid/v1/jwks"><textarea className="code" rows={6} spellCheck={false} value={c.jwks} onChange={set('jwks')} required /></Field>
    <details><summary>Accounts of the agents</summary><div className="fields"><Field label="Namespace"><input value={c.agentNamespace} onChange={set('agentNamespace')} required /></Field><Field label="Service account of the agents"><input value={c.agentServiceAccount} onChange={set('agentServiceAccount')} required /></Field><Field label="Service account of the controller"><input value={c.controllerServiceAccount} onChange={set('controllerServiceAccount')} required /></Field></div></details>
    <Problem>{act.error}</Problem><footer><button type="button" onClick={onClose}>Cancel</button><button className="primary" disabled={act.busy}>{cluster ? 'Save cluster' : 'Register'}</button></footer>
  </form></Dialog>
}

function ClusterDialog({ cluster, onClose, onEdit, onRemove }: { cluster: Cluster; onClose: () => void; onEdit: () => void; onRemove: () => void }) {
  const { me } = useApp()
  const { data, error } = useData<{ agents?: Agent[] }>(`clusters/${encodeURIComponent(cluster.name)}/agents`, {}, 5000)
  const [revoke, setRevoke] = useState<Agent>()
  const admin = can(me, 'ROLE_ADMIN', cluster.name)
  return <Dialog title={`Agents of ${cluster.name}`} onClose={onClose}><div className="col"><Problem>{error}</Problem>
    {!data ? !error && <Loading /> : !data.agents?.length ? <Empty title="No agent has connected yet" /> : <div className="scroll"><table className="t w620"><thead><tr><th scope="col">Agent</th><th scope="col">Version</th><th scope="col">Pods protected</th><th scope="col">Failed</th><th scope="col">Rules restored</th><th scope="col">Last report</th><th scope="col"><Hidden>Revoke</Hidden></th></tr></thead>
      <tbody>{data.agents.map(a => <tr key={a.identity}><th scope="row" className="mono">{a.identity}</th><td>{a.version}</td><td className="num">{count(a.podsProtected)}</td><td className="num">{count(a.podsFailed)}</td><td className="num">{count(a.rulesRestored)}</td><td><When t={a.lastSeen} /></td><td className="end">{admin && <button type="button" className="compact" aria-label={`Revoke ${a.identity}`} onClick={() => setRevoke(a)}>Revoke</button>}</td></tr>)}</tbody></table></div>}
    {admin && <div className="row"><button type="button" onClick={onEdit}>Edit cluster</button><button type="button" onClick={onRemove}>Remove cluster</button></div>}</div>
    {revoke && <Confirm title="Revoke the certificates?" action="Revoke" onClose={() => setRevoke(undefined)} onConfirm={comment => call('POST', `clusters/${encodeURIComponent(cluster.name)}/revoke`, {}, { identity: revoke.identity, comment })}><p className="breaks">{revoke.identity} must enrol again. Rules that it already has stay in force.</p></Confirm>}
  </Dialog>
}

function ClusterRow({ cluster, health, onOpen }: { cluster: Cluster; health?: ClusterHealth; onOpen: () => void }) {
  const { data } = useData<{ workloads?: WorkloadInfo[] }>(`clusters/${encodeURIComponent(cluster.name)}/workloads`, {}, 30000)
  const agents = health?.agentList ?? [], silent = agents.filter(a => a.silent), last = agents.map(a => a.lastSeen ?? '').sort().at(-1)
  const mode = commonMode(data?.workloads ?? [])
  return <tr><th scope="row" className="strong"><button type="button" className="link strong" aria-label={`Agents of ${cluster.name}`} onClick={onOpen}>{cluster.name}</button></th>
    <td>{health ? agentsText(health) : ''}{silent.length > 0 && <div className="small warn">{silent.length === 1 ? `${silent[0].name} is not reporting` : `${silent[0].name} and ${silent.length - 1} more are not reporting`}</div>}</td>
    <td><When t={last} /></td><td>{!data?.workloads?.length ? '' : mode === 'MODE_RESTRICTIVE' ? 'Restrictive' : mode === 'MODE_PERMISSIVE' ? 'Permissive' : 'Mixed'}</td></tr>
}

function Clusters() {
  const { me, clusters, reloadClusters } = useApp()
  const { data } = useData<Overview>('overview', { since: '3600s' }, 15000)
  const [open, setOpen] = useState<{ what: 'edit' | 'agents' | 'delete'; cluster?: Cluster }>()
  const done = () => { setOpen(undefined); reloadClusters() }
  return <Section id="clusters" title="Clusters and agents" text="Each cluster runs agents that enforce your rules." side={can(me, 'ROLE_ADMIN') && <button type="button" className="primary" onClick={() => setOpen({ what: 'edit' })}>Register cluster</button>}>
    {!clusters.length ? <Empty title="No cluster is registered" /> : <div className="scroll"><table className="t w560"><thead><tr><th scope="col" style={{ width: '22%' }}>Cluster</th><th scope="col" style={{ width: '30%' }}>Agents</th><th scope="col" style={{ width: '24%' }}>Last report</th><th scope="col">Mode</th></tr></thead>
      <tbody>{clusters.map(c => <ClusterRow key={c.name} cluster={c} health={data?.clusters?.find(h => h.cluster === c.name)} onOpen={() => setOpen({ what: 'agents', cluster: c })} />)}</tbody></table></div>}
    {open?.what === 'edit' && <ClusterEditor cluster={open.cluster} onClose={() => setOpen(undefined)} onDone={done} />}
    {open?.what === 'agents' && <ClusterDialog cluster={open.cluster!} onClose={() => setOpen(undefined)} onEdit={() => setOpen({ ...open, what: 'edit' })} onRemove={() => setOpen({ ...open, what: 'delete' })} />}
    {open?.what === 'delete' && <Confirm title={`Remove ${open.cluster!.name}?`} action="Remove cluster" onClose={() => setOpen(undefined)} onConfirm={async comment => { await call('DELETE', `clusters/${encodeURIComponent(open.cluster!.name)}`, { comment }); reloadClusters() }}>
      <p>Its requests, statistics and inventory are deleted. The agents keep the rules that they have, but get no new ones.</p></Confirm>}
  </Section>
}

// --- access
function Access() {
  const { clusters } = useApp()
  const { data, error, reload } = useData<{ grants?: Grant[] }>('grants')
  const [adding, setAdding] = useState(false)
  const [kind, setKind] = useState<'group' | 'user'>('group')
  const [name, setName] = useState('')
  const [role, setRole] = useState<Role>('ROLE_VIEWER')
  const [cluster, setCluster] = useState('')
  const [namespace, setNamespace] = useState('')
  const act = useAction()
  const put = async (grant: Grant, remove = false) => { const ok = await act.run(() => call('PUT', 'grants', {}, { grant, remove })); reload(); return ok }
  const add = async (e: FormEvent) => { e.preventDefault(); if (await put({ [kind]: name.trim(), role, cluster, namespace: namespace.trim() })) { setName(''); setAdding(false) } }
  return <Section id="access" title="Access" text="People see and change only what their role allows. The login token is a full administrator."
    side={!adding ? <button type="button" onClick={() => setAdding(true)}>Add someone</button> : <form onSubmit={add}>
      <Segments label="Kind" value={kind} onChange={setKind} options={[['group', 'Group'], ['user', 'Person']]} />
      <Field label="Name" hint="As your identity provider sends it."><input value={name} onChange={e => setName(e.target.value)} required /></Field>
      <Field label="Role"><Choice value={role} onChange={setRole} options={roles} /></Field>
      <Field label="Cluster"><Choice value={cluster} onChange={setCluster} options={[['', 'All clusters'], ...clusters.map(c => [c.name, c.name] as const)]} /></Field>
      <Field label="Namespace"><input value={namespace} placeholder="All namespaces" onChange={e => setNamespace(e.target.value)} /></Field>
      <div className="row"><button className="primary" disabled={act.busy}>Add</button><button type="button" onClick={() => setAdding(false)}>Cancel</button></div></form>}>
    <Problem>{error ?? act.error}</Problem>
    {!data ? !error && <Loading /> : !data.grants?.length ? <Empty title="Nobody has a role yet">Only the login token works. Without a role, nobody sees anything.</Empty> : <div className="scroll"><table className="t w560"><thead><tr><th scope="col" style={{ width: '40%' }}>Who</th><th scope="col" style={{ width: '26%' }}>Can see</th><th scope="col">Role</th><th scope="col"><Hidden>Remove</Hidden></th></tr></thead>
      <tbody>{data.grants.map(g => {
        const who = g.user || g.group
        return <tr key={`${g.user}|${g.group}|${g.cluster}|${g.namespace}`}><th scope="row" className="strong breaks">{who}{g.user && <div className="muted small plain-text">Person</div>}</th><td>{place(g)}</td><td><div className="w160"><Choice label={`Role for ${who}`} value={g.role ?? 'ROLE_VIEWER'} disabled={act.busy} onChange={role => put({ ...g, role })} options={roles} /></div></td>
          <td className="end"><button type="button" disabled={act.busy} aria-label={`Remove ${who}`} onClick={() => put(g, true)}>Remove</button></td></tr>
      })}</tbody></table></div>}
  </Section>
}

// --- alerts
const alertRows: { kind: AlertKind; title: string; text: string; on: string; send: string; limit: string; options: [number, string][] }[] = [
  { kind: 'ALERT_KIND_REQUEST_WAITING', title: 'A request is waiting', text: 'No rule covers the connection', on: 'Alert on waiting requests', send: 'Send waiting requests to', limit: 'How long a request waits first', options: [[0, 'Right away'], [300, 'After 5 minutes'], [1800, 'After 30 minutes']] },
  { kind: 'ALERT_KIND_AGENT_SILENT', title: 'An agent stops reporting', text: 'New connections on its node may be blocked', on: 'Alert on silent agents', send: 'Send agent alerts to', limit: 'How long an agent is silent first', options: [[60, '1 minute'], [300, '5 minutes'], [900, '15 minutes']] },
  { kind: 'ALERT_KIND_DENIED_JUMP', title: 'Denied connections jump', text: 'From one workload', on: 'Alert on denied connections', send: 'Send denied connection alerts to', limit: 'How many denied connections', options: [[10, '10 in an hour'], [50, '50 in an hour'], [200, '200 in an hour']] },
  { kind: 'ALERT_KIND_RESTRICTIVE_OFF', title: 'Restrictive mode is switched off', text: 'For a cluster, namespace or workload', on: 'Alert on mode changes', send: 'Send mode alerts to', limit: '', options: [] },
  { kind: 'ALERT_KIND_RULE_ENDING', title: 'A rule is about to end', text: 'So its traffic isn’t held by surprise', on: 'Alert on rules about to end', send: 'Send ending rule alerts to', limit: 'How long before a rule ends', options: [[3600, '1 hour before'], [86400, '1 day before'], [604800, '7 days before']] },
]
const seconds = (n: number) => (n % 86400 === 0 ? `${n / 86400} days` : n % 3600 === 0 ? `${n / 3600} hours` : n % 60 === 0 ? `${n / 60} minutes` : `${n} seconds`)
// A value that was set through the API may be none of ours. It is shown as it is.
const withOwn = (options: [number, string][], now: number, text: (n: number) => string): Options<string> => [...(options.some(o => o[0] === now) ? options : [...options, [now, text(now)] as [number, string]])].map(([n, t]) => [String(n), t])

function DestinationForm({ old, onDone, onCancel }: { old?: Destination; onDone: (text: string) => void; onCancel: () => void }) {
  const [type, setType] = useState<DestinationType>(old?.type ?? 'ALERT_DESTINATION_TYPE_WEBHOOK')
  const [d, setD] = useState<Destination>({ name: old?.name ?? '', url: old?.url ?? '', room: old?.room ?? '', secret: '' })
  const act = useAction()
  const matrix = type === 'ALERT_DESTINATION_TYPE_MATRIX', keeps = old?.hasSecret && d.url === old.url
  const set = (k: 'name' | 'url' | 'room' | 'secret') => (e: { target: { value: string } }) => setD({ ...d, [k]: e.target.value })
  const save = (e: FormEvent) => { e.preventDefault(); act.run(async () => { await call('PUT', 'alert-destinations', {}, { destination: { id: old?.id, type, name: d.name?.trim(), url: d.url?.trim(), room: matrix ? d.room?.trim() : '', secret: d.secret?.trim() } }); onDone(`${old ? 'Saved' : 'Added'} ${d.name?.trim()}.`) }) }
  return <form onSubmit={save}>
    {!old && <div className="options two" role="group" aria-label="Type">{([['ALERT_DESTINATION_TYPE_WEBHOOK', 'Webhook'], ['ALERT_DESTINATION_TYPE_MATRIX', 'Matrix']] as const).map(([t, l]) => <button key={t} type="button" aria-pressed={t === type} onClick={() => setType(t)}>{l}</button>)}</div>}
    <Field label="Name"><input value={d.name} onChange={set('name')} required maxLength={100} placeholder={matrix ? 'Security room' : 'SIEM webhook'} /></Field>
    <Field label={matrix ? 'Homeserver' : 'Address'} hint={matrix ? undefined : 'Gets a POST with JSON for every message.'}><input type="url" value={d.url} onChange={set('url')} required placeholder={matrix ? 'https://matrix.example.com' : 'https://'} /></Field>
    {matrix && <Field label="Room ID" hint="From the settings of the room. The account must have joined it."><input value={d.room} onChange={set('room')} required placeholder="!abc:example.com" /></Field>}
    <Field label={matrix ? 'Access token' : 'Key for the signature (optional)'} hint={keeps ? 'Leave this empty to keep the old one.' : matrix ? 'Of an account made only for this.' : 'At least 24 characters. The receiver can check with it that a message is real.'}><input type="password" autoComplete="off" value={d.secret} onChange={set('secret')} required={matrix && !keeps} /></Field>
    <Problem>{act.error}</Problem>
    <div className="row"><button className="primary" disabled={act.busy}>{old ? 'Save' : 'Add'}</button><button type="button" onClick={onCancel}>Cancel</button></div>
  </form>
}

function Alerts() {
  const { data, error, reload } = useData<AlertData>('alerts', {}, 15000)
  const [adding, setAdding] = useState(false)
  const [edit, setEdit] = useState<Destination>()
  const [remove, setRemove] = useState<Destination>()
  const [done, setDone] = useState('')
  const act = useAction()
  const to = data?.destinations ?? [], repeat = Number.parseInt(data?.repeatAfter ?? '3600s')
  const put = async (a: Alert) => { setDone(''); await act.run(() => call('PUT', `alerts/${a.kind}`, {}, { alert: a })); reload() }
  const finished = (text: string) => { setDone(text); setAdding(false); setEdit(undefined); reload() }
  const test = (d: Destination) => { setDone(''); act.run(async () => {
    const r = await call<{ ok?: boolean; error?: string }>('POST', `alert-destinations/${d.id}/test`, {}, {})
    reload()
    if (!r.ok) throw new Error(`The test did not reach ${d.name}: ${r.error}`)
    setDone(`The test reached ${d.name}.`)
  }) }
  const failed = (d: Destination) => !!d.lastFailed && (!d.lastSent || Date.parse(d.lastFailed) > Date.parse(d.lastSent))
  return <Section id="alerts" title="Alerts" text="Get told when something needs a person. Repeats about the same workload are sent once." side={<>
    {adding ? <DestinationForm onDone={finished} onCancel={() => setAdding(false)} /> : <button type="button" onClick={() => setAdding(true)}>Add destination</button>}
    {data && <Field label="Send repeats again after"><Choice value={String(repeat)} disabled={act.busy} onChange={async v => { await act.run(() => call('PUT', 'alert-repeat', {}, { repeatAfter: `${v}s` })); reload() }} options={withOwn([[900, '15 minutes'], [3600, '1 hour'], [86400, '1 day']], repeat, seconds)} /></Field>}</>}>
    {(done || error || act.error) && <div><Note>{done}</Note><Problem>{error ?? act.error}</Problem></div>}
    {!data ? !error && <Loading /> : <><div className="scroll"><table className="t w660"><thead><tr><th scope="col" style={{ width: '38%' }}>Alert when</th><th scope="col" style={{ width: '22%' }}>Limit</th><th scope="col" style={{ width: '26%' }}>Send to</th><th scope="col">On</th></tr></thead><tbody>{alertRows.map(row => {
      const a = data.alerts?.find(a => a.kind === row.kind) ?? { kind: row.kind }, limit = a.limit ?? 0
      return <tr key={row.kind}><th scope="row"><strong>{row.title}</strong><div className="muted small">{row.text}</div></th>
        <td>{row.limit ? <Choice label={row.limit} value={String(limit)} disabled={act.busy} onChange={v => put({ ...a, limit: Number(v) })} options={withOwn(row.options, limit, n => (row.kind === 'ALERT_KIND_DENIED_JUMP' ? `${n} in an hour` : seconds(n)))} /> : 'Every time'}</td>
        <td><Choice label={row.send} value={a.destinationId ?? ''} disabled={act.busy} onChange={v => put({ ...a, destinationId: v })} options={[['', 'Nobody'], ...to.map(d => [d.id!, d.name!] as const)]} /></td>
        <td><label className="check"><input type="checkbox" aria-label={row.on} checked={!!a.enabled} disabled={act.busy} onChange={e => put({ ...a, enabled: e.target.checked })} /><span aria-hidden="true">{a.enabled ? 'On' : 'Off'}</span></label></td></tr>
    })}</tbody></table></div>
      {!to.length ? <Empty title="Alerts go nowhere yet">Add a destination, and all alerts are sent to it.</Empty> : <div className="scroll"><table className="t w660"><thead><tr><th scope="col" style={{ width: '32%' }}>Send to</th><th scope="col" style={{ width: '14%' }}>Type</th><th scope="col">Last sent</th><th scope="col"><Hidden>Actions</Hidden></th></tr></thead><tbody>{to.map(d => <tr key={d.id}>
        <th scope="row" className="strong breaks">{d.name}</th><td>{d.type === 'ALERT_DESTINATION_TYPE_MATRIX' ? 'Matrix' : 'Webhook'}</td>
        <td>{failed(d) ? <><strong className="warn">Failed {inText(when(d.lastFailed, true))}</strong><div className="small warn breaks">{d.error}</div></> : d.lastSent ? <When t={d.lastSent} today /> : <span className="muted">Never</span>}</td>
        <td className="end"><div className="row nowrap"><button type="button" disabled={act.busy} aria-label={`Send a test to ${d.name}`} onClick={() => test(d)}>Send test</button><button type="button" aria-label={`Edit ${d.name}`} onClick={() => setEdit(d)}>Edit</button><button type="button" aria-label={`Delete ${d.name}`} onClick={() => setRemove(d)}>Delete</button></div></td></tr>)}</tbody></table></div>}</>}
    {edit && <Dialog title={`Edit ${edit.name}`} onClose={() => setEdit(undefined)}><DestinationForm old={edit} onDone={finished} onCancel={() => setEdit(undefined)} /></Dialog>}
    {remove && <Dialog title={`Delete ${remove.name}?`} onClose={() => setRemove(undefined)}><p>Alerts that are sent there go to nobody until you choose another destination.</p><footer><button type="button" onClick={() => setRemove(undefined)}>Cancel</button><button type="button" className="orange" disabled={act.busy} onClick={async () => { await act.run(() => call('DELETE', `alert-destinations/${remove.id}`)); setRemove(undefined); reload() }}>Delete</button></footer></Dialog>}
  </Section>
}

// --- built-in rules
const letsThrough: Record<string, string> = { 'cluster-dns': 'DNS to the resolvers of the cluster', 'health-probe': 'Node to its own pods, on probe ports', loopback: 'Connections of a pod to itself' }
const settingPlace = (s: ExemptionSetting) => (s.workload ? `${workload(s.workload, s.namespace)} in ${s.cluster || 'all clusters'}` : place(s))

function BuiltinDialog({ name, settings, onClose, onChanged }: { name: string; settings: ExemptionSetting[]; onClose: () => void; onChanged: () => void }) {
  const { clusters, cluster } = useApp()
  const [where, setWhere] = useState(cluster)
  const [scope, setScope] = useState('')
  const [kind, setKind] = useState('Deployment')
  const [enabled, setEnabled] = useState<'off' | 'on'>('off')
  const act = useAction()
  const put = (setting: ExemptionSetting, remove = false) => act.run(async () => { await call('PUT', 'exemptions', {}, { setting, remove }); setScope(''); onChanged() })
  return <Dialog title={builtinName[name] ?? name} onClose={onClose}><div className="col">
    <p className="muted">Where this is off, the same traffic needs a rule. The setting for the narrower place wins.</p>
    {settings.length > 0 && <table className="t"><tbody>{settings.map((s, i) => <tr key={i}><th scope="row" className="strong">{settingPlace(s)}</th><td>{s.enabled ? 'On' : 'Off'}</td><td className="end"><button type="button" disabled={act.busy} aria-label={`Remove the setting for ${settingPlace(s)}`} onClick={() => put(s, true)}>Remove</button></td></tr>)}</tbody></table>}
    <form onSubmit={e => { e.preventDefault(); act.run(async () => { const s = scope.trim() ? parseScope(scope, kind) : {}; await call('PUT', 'exemptions', {}, { setting: { exemption: name, cluster: where, ...s, enabled: enabled === 'on' } }); setScope(''); onChanged() }) }}>
      <div className="fields"><Field label="Switch"><Choice value={enabled} onChange={setEnabled} options={[['off', 'Off'], ['on', 'On']]} /></Field>
        <Field label="Cluster"><Choice value={where} onChange={setWhere} options={[['', 'All clusters'], ...clusters.map(c => [c.name, c.name] as const)]} /></Field>
        <div className="field"><Field label="Namespace or workload"><input value={scope} placeholder="All, or for example shop or shop/web" onChange={e => setScope(e.target.value)} /></Field>
          {namesOne(scope) && <Choice label="Kind of the workload" value={kind} onChange={setKind} options={['Deployment', 'StatefulSet', 'DaemonSet', 'Job', 'CronJob', 'ReplicaSet', 'Pod'].map(k => [k, k] as const)} />}</div></div>
      <Problem>{act.error}</Problem><footer><button className="primary" disabled={act.busy}>Save</button></footer></form></div>
  </Dialog>
}

function Builtin() {
  const { data, error, reload } = useData<{ builtin?: { name?: string; description?: string }[]; settings?: ExemptionSetting[] }>('exemptions')
  const [open, setOpen] = useState('')
  const order = ['cluster-dns', 'health-probe', 'loopback'], list = [...(data?.builtin ?? [])].sort((a, b) => order.indexOf(a.name!) - order.indexOf(b.name!))
  const settings = (name?: string) => (data?.settings ?? []).filter(s => s.exemption === name)
  return <Section id="builtin" title="Built-in rules" text="These keep a cluster working. Switch one off for a cluster, namespace or workload if you want to cover it yourself.">
    <Problem>{error}</Problem>
    {!data ? !error && <Loading /> : <div className="scroll"><table className="t w560"><thead><tr><th scope="col" style={{ width: '24%' }}>Rule</th><th scope="col" style={{ width: '34%' }}>Lets through</th><th scope="col">Switched off in</th><th scope="col"><Hidden>Change</Hidden></th></tr></thead><tbody>{list.map(b => {
      const all = settings(b.name), off = all.filter(s => !s.enabled), title = builtinName[b.name!] ?? b.name
      return <tr key={b.name}><th scope="row" className="strong">{title}</th><td>{letsThrough[b.name!] ?? b.description}</td><td>{off.length ? off.map(settingPlace).join(', ') : 'Nowhere'}</td>
        <td className="end"><button type="button" aria-label={all.length ? `Change where ${title} is off` : `Switch off ${title} for a place`} onClick={() => setOpen(b.name!)}>{all.length ? 'Change' : 'Switch off'}</button></td></tr>
    })}</tbody></table></div>}
    {open && <BuiltinDialog name={open} settings={settings(open)} onClose={() => setOpen('')} onChanged={reload} />}
  </Section>
}

// --- applications that act for people
const scopeName = (s: string[] = []) => (s.includes('write') ? 'Look, decide and change rules' : s.includes('decide') ? 'Look and decide' : 'Look only')
function Apps({ apps, url, reload }: { apps: ConnectedApp[]; url: string; reload: () => void }) {
  const act = useAction()
  return <Section id="apps" title="Connected apps" text="Apps such as AI assistants can use KubeKnock for you through MCP. Each one can do at most what you can.">
    <div><strong>Address for the app</strong><div className="mono">{url}</div><p className="muted small">The app opens a page here, where you decide what it may do.</p></div>
    <Problem>{act.error}</Problem>
    {!apps.length ? <Empty title="No app is connected" /> : <div className="scroll"><table className="t w660"><thead><tr><th scope="col" style={{ width: '24%' }}>App</th><th scope="col">For</th><th scope="col" style={{ width: '24%' }}>May</th><th scope="col">Last used</th><th scope="col">Ends</th><th scope="col"><Hidden>Disconnect</Hidden></th></tr></thead>
      <tbody>{apps.map(a => <tr key={a.id}><th scope="row" className="strong breaks">{a.name}</th><td className="breaks">{person(a.user)}</td><td>{scopeName(a.scopes)}</td><td>{a.lastUsed ? <When t={a.lastUsed} today /> : 'Never'}</td><td><When t={a.expiresAt} today /></td>
        <td className="end"><button type="button" disabled={act.busy} aria-label={`Disconnect ${a.name}`} onClick={async () => { await act.run(() => call('DELETE', `apps/${a.id}`)); reload() }}>Disconnect</button></td></tr>)}</tbody></table></div>}
  </Section>
}

export function Settings() {
  const { me } = useApp()
  const admin = me.grants?.some(g => g.role === 'ROLE_ADMIN'), full = can(me, 'ROLE_ADMIN')
  const apps = useData<{ apps?: ConnectedApp[]; mcpUrl?: string }>('apps', {}, 15000)
  const links = [['clusters', 'Clusters and agents'], ...(admin ? [['access', 'Access']] : []), ...(full ? [['alerts', 'Alerts']] : []), ...(admin ? [['builtin', 'Built-in rules']] : []), ...(apps.data?.mcpUrl ? [['apps', 'Connected apps']] : []), ...(full ? [['audit', 'Audit log']] : [])]
  useEffect(() => { if (location.hash) document.getElementById(location.hash.slice(1))?.scrollIntoView() }, [])
  return <Page title="Settings">
    <nav className="sections" aria-label="Sections">{links.map(([id, name]) => <a key={id} href={`#${id}`}>{name}</a>)}</nav>
    <Clusters />{admin && <Access />}{full && <Alerts />}{admin && <Builtin />}
    {apps.data?.mcpUrl && <Apps apps={apps.data.apps ?? []} url={apps.data.mcpUrl} reload={apps.reload} />}
    {full && <Section id="audit" title="Audit log" text="Who changed what, newest first."><AuditTable /></Section>}
  </Page>
}
