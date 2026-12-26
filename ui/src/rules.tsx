import { useRef, useState, type FormEvent } from 'react'
import { call, get, type Action, type Direction, type Peer, type Port, type Revision, type Rule } from './api'
import { Ago, Choice, Confirm, Dialog, Empty, Field, Loading, Page, Problem, can, directionName, peerKind, peerText, portsText, time, useAction, useApp, useData, workload } from './lib'

type PeerType = 'any' | 'workload' | 'service' | 'namespace' | 'hostname' | 'cidr'
const peerType = (p?: Peer): PeerType => (['any', 'workload', 'service', 'namespace', 'hostname', 'cidr'] as const).find(k => p?.[k]) ?? 'hostname'

// parsePorts reads "TCP 443, UDP 53". A protocol alone means all of its ports.
export function parsePorts(s: string): Port[] {
  return s.split(',').map(x => x.trim()).filter(Boolean).map(x => {
    const m = /^(tcp|udp)?\s*[/ ]?\s*(\d+)?$/i.exec(x)
    const port = Number(m?.[2] ?? 0)
    if (!m || (m[2] && (port < 1 || port > 65535))) throw new Error(`“${x}” is not a port. Write for example: TCP 443, UDP 53`)
    return { protocol: m[1]?.toUpperCase() === 'UDP' ? 'PROTOCOL_UDP' : 'PROTOCOL_TCP', port }
  })
}
const portsInput = (ps?: Port[]) => (ps ?? []).map(p => `${p.protocol === 'PROTOCOL_UDP' ? 'UDP' : 'TCP'}${p.port ? ` ${p.port}` : ''}`).join(', ')

export function parseLabels(s: string) {
  const out: Record<string, string> = {}
  for (const x of s.split(',').map(x => x.trim()).filter(Boolean)) {
    const i = x.indexOf('=')
    if (i < 1) throw new Error(`“${x}” is not a label. Write for example: app=web, tier=front`)
    out[x.slice(0, i).trim()] = x.slice(i + 1).trim()
  }
  return out
}

const pad = (n: number) => String(n).padStart(2, '0')
function localTime(t?: string) {
  if (!t) return ''
  const d = new Date(t)
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

export function RuleEditor({ rule, onClose, onSaved }: { rule: Rule; onClose: () => void; onSaved: () => void }) {
  const { clusters } = useApp()
  const s = rule.scope ?? {}, p = rule.peer ?? {}
  const [name, setName] = useState(rule.name ?? '')
  const [action, setAction] = useState<Action>(rule.action ?? 'ACTION_ALLOW')
  const [direction, setDirection] = useState<Direction>(rule.direction ?? 'DIRECTION_EGRESS')
  const [cluster, setCluster] = useState(s.cluster ?? '')
  const [namespace, setNamespace] = useState(s.namespace ?? '')
  const [kind, setKind] = useState(s.workload?.kind ?? 'Deployment')
  const [wname, setWname] = useState(s.workload?.name ?? '')
  const [account, setAccount] = useState(s.serviceAccount ?? '')
  const [labels, setLabels] = useState(Object.entries(s.matchLabels ?? {}).map(([k, v]) => `${k}=${v}`).join(', '))
  const [type, setType] = useState<PeerType>(peerType(p))
  const [pns, setPns] = useState(p.workload?.namespace ?? p.service?.namespace ?? p.namespace ?? '')
  const [pkind, setPkind] = useState(p.workload?.workload?.kind ?? 'Deployment')
  const [pname, setPname] = useState(p.workload?.workload?.name ?? p.service?.name ?? '')
  const [text, setText] = useState(p.hostname ?? p.cidr ?? '')
  const [ports, setPorts] = useState(portsInput(rule.ports))
  const [until, setUntil] = useState(localTime(rule.expiresAt))
  const [reason, setReason] = useState(rule.reason ?? '')
  const [comment, setComment] = useState('')
  const act = useAction()
  const save = async (e: FormEvent) => {
    e.preventDefault()
    const ok = await act.run(async () => {
      const peer: Peer = type === 'any' ? { any: true } : type === 'workload' ? { workload: { namespace: pns, workload: { kind: pkind, name: pname } } } : type === 'service' ? { service: { namespace: pns, name: pname } } : type === 'namespace' ? { namespace: pns } : { [type]: text.trim() }
      const r: Rule = {
        id: rule.id, revision: rule.revision, name: name.trim(), action, direction, peer, ports: parsePorts(ports), process: rule.process, reason,
        scope: { cluster, namespace: namespace.trim(), workload: wname.trim() ? { kind, name: wname.trim() } : undefined, serviceAccount: account.trim(), matchLabels: parseLabels(labels) },
        // The input has no seconds. Keep the exact time if nobody changed it.
        expiresAt: until ? (until === localTime(rule.expiresAt) ? rule.expiresAt : new Date(until).toISOString()) : undefined,
      }
      if (rule.id) await call('PUT', `rules/${rule.id}`, {}, { rule: r, comment })
      else await call('POST', 'rules', {}, { rule: r, comment })
    })
    if (ok) onSaved()
  }
  const kinds = ['Deployment', 'StatefulSet', 'DaemonSet', 'Job', 'CronJob', 'ReplicaSet', 'Pod']
  const kindList = (v: string) => (kinds.includes(v) ? kinds : [v, ...kinds]).map(k => [k, k] as [string, string])
  return <Dialog title={rule.id ? 'Edit rule' : 'New rule'} onClose={onClose} wide>
    <form onSubmit={save}>
      <div className="grid">
        <Field label="Name"><input value={name} onChange={e => setName(e.target.value)} required maxLength={253} autoFocus /></Field>
        <Field label="Action"><Choice label="Action" value={action} onChange={setAction} options={[['ACTION_ALLOW', 'Allow'], ['ACTION_DENY', 'Deny']]} /></Field>
      </div>
      <fieldset><legend>Applies to</legend><div className="grid">
        <Field label="Cluster"><Choice label="Cluster" value={cluster} onChange={setCluster} options={[['', 'All clusters'], ...clusters.map(c => [c.name, c.name] as [string, string])]} /></Field>
        <Field label="Namespace" hint="Empty: all namespaces"><input value={namespace} onChange={e => setNamespace(e.target.value)} /></Field>
        <Field label="Workload kind"><Choice label="Workload kind" value={kind} onChange={setKind} options={kindList(kind)} /></Field>
        <Field label="Workload name" hint="Empty: all workloads"><input value={wname} onChange={e => setWname(e.target.value)} /></Field>
        <Field label="Service account"><input value={account} onChange={e => setAccount(e.target.value)} /></Field>
        <Field label="Labels"><input value={labels} placeholder="app=web, tier=front" onChange={e => setLabels(e.target.value)} /></Field>
      </div></fieldset>
      <fieldset><legend>Connection</legend><div className="grid">
        <Field label="Direction"><Choice label="Direction" value={direction} onChange={setDirection} options={[['DIRECTION_EGRESS', 'Outgoing'], ['DIRECTION_INGRESS', 'Incoming']]} /></Field>
        <Field label="Peer type"><Choice label="Peer type" value={type} onChange={setType} options={[['hostname', 'Host name'], ['cidr', 'Address range'], ['service', 'Service'], ['workload', 'Workload'], ['namespace', 'Namespace'], ['any', 'Anything']]} /></Field>
        {(type === 'workload' || type === 'service' || type === 'namespace') && <Field label="Peer namespace"><input value={pns} onChange={e => setPns(e.target.value)} required /></Field>}
        {type === 'workload' && <Field label="Peer kind"><Choice label="Peer kind" value={pkind} onChange={setPkind} options={kindList(pkind)} /></Field>}
        {(type === 'workload' || type === 'service') && <Field label="Peer name"><input value={pname} onChange={e => setPname(e.target.value)} required /></Field>}
        {(type === 'hostname' || type === 'cidr') && <Field label={type === 'cidr' ? 'Address range' : 'Host name'}><input value={text} placeholder={type === 'cidr' ? '192.0.2.0/24' : 'api.example.com or *.example.com'} onChange={e => setText(e.target.value)} required /></Field>}
        <Field label="Ports" hint="For example: TCP 443, UDP 53. Empty: all ports"><input value={ports} onChange={e => setPorts(e.target.value)} /></Field>
      </div></fieldset>
      <div className="grid">
        <Field label="Ends at" hint="Empty: never"><input type="datetime-local" value={until} onChange={e => setUntil(e.target.value)} /></Field>
        <Field label="Why this rule exists"><input value={reason} onChange={e => setReason(e.target.value)} /></Field>
        <Field label="Comment for the history"><input value={comment} onChange={e => setComment(e.target.value)} maxLength={1000} /></Field>
      </div>
      <Problem>{act.error}</Problem>
      <footer><button type="button" onClick={onClose}>Cancel</button><button className="primary" disabled={act.busy}>Save rule</button></footer>
    </form>
  </Dialog>
}

const Summary = ({ r }: { r?: Rule }) => !r ? <span className="muted">—</span> : <span>{r.name}: {r.action === 'ACTION_DENY' ? 'deny' : 'allow'} {r.scope?.workload ? workload(r.scope.workload, r.scope.namespace) : r.scope?.namespace || 'all'} {directionName(r.direction)} {peerText(r.peer)}, {portsText(r.ports)}{r.expiresAt && `, until ${time(r.expiresAt)}`}</span>

function History({ rule, onClose, onChanged }: { rule: Rule; onClose: () => void; onChanged: () => void }) {
  const { me } = useApp()
  const { data, error } = useData<{ revisions?: Revision[] }>(`rules/${rule.id}/revisions`)
  const act = useAction()
  const editor = can(me, 'ROLE_EDITOR', rule.scope?.cluster, rule.scope?.namespace)
  const back = async (v: Revision) => { if (await act.run(() => call('POST', `rules/${rule.id}/rollback`, {}, { revision: rule.revision, toRevision: v.revision, comment: `Back to revision ${v.revision}` }))) onChanged() }
  return <Dialog title={`History of ${rule.name}`} onClose={onClose} wide>
    <Problem>{error ?? act.error}</Problem>
    {!data ? !error && <Loading /> : <table><thead><tr><th>Revision</th><th>Who</th><th>Before</th><th>After</th><th><span className="hidden">Actions</span></th></tr></thead><tbody>{(data.revisions ?? []).map(v => <tr key={v.revision}>
      <td>{v.revision}<small>{time(v.at)}</small></td><td>{v.author}{v.comment && <small>{v.comment}</small>}</td><td><Summary r={v.before} /></td><td><Summary r={v.after} /></td>
      <td>{editor && v.after && v.revision !== rule.revision && <button disabled={act.busy} onClick={() => back(v)}>Restore</button>}</td>
    </tr>)}</tbody></table>}
  </Dialog>
}

interface ImportResult { created?: string[]; updated?: string[]; unchanged?: number; modes?: number; exemptions?: number }
function Import({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [content, setContent] = useState('')
  const [comment, setComment] = useState('')
  const [preview, setPreview] = useState<ImportResult>()
  const act = useAction()
  const file = useRef<HTMLInputElement>(null)
  const send = (dryRun: boolean) => call<ImportResult>('POST', 'import', {}, { content, dryRun, comment })
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!preview) await act.run(async () => setPreview(await send(true)))
    else if (await act.run(() => send(false))) onDone()
  }
  return <Dialog title="Import rules" onClose={onClose} wide><form onSubmit={submit}>
    <p className="muted">Rules with the same cluster, namespace and name are changed. Rules that are not in the file stay.</p>
    <input ref={file} type="file" accept=".yaml,.yml" aria-label="File" onChange={async e => { const f = e.target.files?.[0]; if (f) { setContent(await f.text()); setPreview(undefined) } }} />
    <Field label="YAML"><textarea rows={14} spellCheck={false} value={content} onChange={e => { setContent(e.target.value); setPreview(undefined) }} required /></Field>
    <Field label="Comment for the history"><input value={comment} onChange={e => setComment(e.target.value)} maxLength={1000} /></Field>
    {preview && <div role="status"><p>{preview.created?.length ?? 0} new, {preview.updated?.length ?? 0} changed, {preview.unchanged ?? 0} unchanged, {preview.modes ?? 0} modes, {preview.exemptions ?? 0} exemptions.</p>
      <ul>{preview.created?.map(n => <li key={n}>New: {n}</li>)}{preview.updated?.map(n => <li key={n}>Changed: {n}</li>)}</ul></div>}
    <Problem>{act.error}</Problem>
    <footer><button type="button" onClick={onClose}>Cancel</button><button className="primary" disabled={act.busy}>{preview ? 'Import' : 'Check the file'}</button></footer>
  </form></Dialog>
}

export function Rules() {
  const { me, cluster } = useApp()
  const { data, error, reload } = useData<{ rules?: Rule[] }>('rules', { cluster }, 10000)
  const [filter, setFilter] = useState('')
  const [open, setOpen] = useState<{ what: 'edit' | 'history' | 'delete'; rule: Rule } | { what: 'import' }>()
  const act = useAction()
  const f = filter.trim().toLowerCase()
  const list = (data?.rules ?? []).filter(r => !f || `${r.name} ${r.scope?.cluster} ${r.scope?.namespace}/${r.scope?.workload?.name} ${peerText(r.peer)} ${portsText(r.ports)} ${r.reason}`.toLowerCase().includes(f))
  const editor = me.grants?.some(g => g.role === 'ROLE_EDITOR' || g.role === 'ROLE_ADMIN')
  const done = () => { setOpen(undefined); reload() }
  const download = () => act.run(async () => {
    const { content = '' } = await get<{ content?: string }>('export', { cluster })
    const a = document.createElement('a')
    a.href = URL.createObjectURL(new Blob([content], { type: 'application/yaml' }))
    a.download = `rules${cluster ? `-${cluster}` : ''}.yaml`
    a.click()
    URL.revokeObjectURL(a.href)
  })
  return <Page title="Rules" intro="A deny rule always wins over an allow rule." actions={<>
    <button onClick={download} disabled={act.busy}>Export</button>
    {editor && <><button onClick={() => setOpen({ what: 'import' })}>Import</button><button className="primary" onClick={() => setOpen({ what: 'edit', rule: { scope: { cluster } } })}>New rule</button></>}</>}>
    <div className="filters"><input type="search" aria-label="Filter" placeholder="Filter by name, workload or peer" value={filter} onChange={e => setFilter(e.target.value)} /></div>
    <Problem>{error ?? act.error}</Problem>
    {!data ? !error && <Loading /> : !list.length ? <Empty title="No rules">{f ? 'Nothing matches the filter.' : 'Create one, or decide a request under Approvals.'}</Empty>
      : <table><thead><tr><th>Rule</th><th>Action</th><th>Applies to</th><th>Connection</th><th>Ports</th><th>Ends</th><th>Changed</th><th><span className="hidden">Actions</span></th></tr></thead><tbody>{list.map(r => {
        const s = r.scope ?? {}, ended = r.expiresAt && Date.parse(r.expiresAt) < Date.now()
        return <tr key={r.id} className={ended ? 'ended' : ''}>
          <td><b>{r.name}</b>{r.reason && <small>{r.reason}</small>}</td>
          <td><span className="tag"><i className={`dot ${r.action === 'ACTION_DENY' ? 'denied' : 'allowed'}`} />{r.action === 'ACTION_DENY' ? 'Deny' : 'Allow'}</span></td>
          <td>{s.workload ? <b>{workload(s.workload, s.namespace)}</b> : s.namespace ? `All of ${s.namespace}` : 'All namespaces'}<small>{[s.cluster ? `in ${s.cluster}` : 'in all clusters', s.serviceAccount && `account ${s.serviceAccount}`, ...Object.entries(s.matchLabels ?? {}).map(([k, v]) => `${k}=${v}`)].filter(Boolean).join(', ')}</small></td>
          <td><span className="muted">{directionName(r.direction)}</span> <b>{peerText(r.peer)}</b><small>{peerKind(r.peer)}</small></td>
          <td>{portsText(r.ports)}</td><td>{ended ? 'Ended' : r.expiresAt ? time(r.expiresAt) : 'Never'}</td><td><Ago t={r.updatedAt} /><small>{r.author}</small></td>
          <td className="buttons">{can(me, 'ROLE_EDITOR', s.cluster, s.namespace) && <><button onClick={() => setOpen({ what: 'edit', rule: r })}>Edit</button><button className="danger" onClick={() => setOpen({ what: 'delete', rule: r })}>Delete</button></>}<button onClick={() => setOpen({ what: 'history', rule: r })}>History</button></td>
        </tr>
      })}</tbody></table>}
    {open?.what === 'edit' && <RuleEditor rule={open.rule} onClose={() => setOpen(undefined)} onSaved={done} />}
    {open?.what === 'history' && <History rule={open.rule} onClose={() => setOpen(undefined)} onChanged={done} />}
    {open?.what === 'import' && <Import onClose={() => setOpen(undefined)} onDone={done} />}
    {open?.what === 'delete' && <Confirm title={`Delete ${open.rule.name}?`} action="Delete rule" danger onClose={() => setOpen(undefined)} onConfirm={async comment => { await call('DELETE', `rules/${open.rule.id}`, { revision: open.rule.revision, comment }); reload() }}>
      <p>New connections are then decided without this rule. Its history stays.</p></Confirm>}
  </Page>
}
