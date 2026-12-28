import { useEffect, useRef, useState, type FormEvent } from 'react'
import { call, get, type Revision, type Rule } from './api'
import { Choice, Dialog, Empty, Field, Glyph, Loading, Note, Page, Problem, Segments, When, can, directionName, inText, peerText, person, portsText, scopeText, useAction, useApp, useData, when } from './lib'
import { RuleFields, ruleOf, useDraft } from './rulefields'

const ended = (r?: Rule) => !!r?.expiresAt && Date.parse(r.expiresAt) < Date.now()
const endsText = (r?: Rule) => (!r?.expiresAt ? 'Never' : ended(r) ? 'Ended' : when(r.expiresAt, true))
const actionName = (r?: Rule) => (r?.action === 'ACTION_DENY' ? 'Deny' : 'Allow')
const clusterName = (r?: Rule) => r?.scope?.cluster || 'All clusters'

const parts: [string, (r: Rule) => string][] = [
  ['Name', r => r.name ?? ''], ['Action', actionName], ['Applies to', r => scopeText(r.scope)], ['Cluster', clusterName], ['Direction', r => (r.direction === 'DIRECTION_INGRESS' ? 'incoming' : 'outgoing')],
  ['Destination', r => peerText(r.peer)], ['Ports', r => portsText(r.ports)], ['End', r => (r.expiresAt ? when(r.expiresAt, true) : 'never')], ['Service account', r => r.scope?.serviceAccount || 'any'],
  ['Labels', r => Object.entries(r.scope?.matchLabels ?? {}).map(x => x.join('=')).sort().join(', ') || 'none'], ['Reason', r => r.reason || 'none'], ['Program', r => r.process || 'any'],
]
function changeText(v: Revision) {
  if (!v.before) return 'Rule created'
  if (!v.after) return 'Rule deleted'
  const all = parts.filter(([, f]) => f(v.before!) !== f(v.after!)).map(([name, f], i) => `${i ? name.charAt(0).toLowerCase() + name.slice(1) : name} changed from ${f(v.before!)}`)
  return all.join(', ') || 'Saved without a change'
}

function History({ rule, editor, onRestored }: { rule: Rule; editor: boolean; onRestored: (r: Rule, from: string) => void }) {
  const { data, error } = useData<{ revisions?: Revision[] }>(`rules/${rule.id}/revisions`)
  const act = useAction()
  const back = (v: Revision) => act.run(async () => onRestored(await call<Rule>('POST', `rules/${rule.id}/rollback`, {}, { revision: rule.revision, toRevision: v.revision, comment: `Back to the version from ${inText(when(v.at, true))}` }), inText(when(v.at, true))))
  return <div><Problem>{error ?? act.error}</Problem>{!data ? !error && <Loading /> : (data.revisions ?? []).map((v, i) => <div key={v.revision} className="version">
    <div><strong>{i ? changeText(v) : 'Current version'}</strong>{!i && <div className="small breaks">{changeText(v)}</div>}<div className="muted small"><When t={v.at} today />, {person(v.author)}</div>{v.comment && <div className="muted small breaks">{v.comment}</div>}</div>
    {i > 0 && v.after && editor && <button type="button" disabled={act.busy} onClick={() => back(v)}>Restore</button>}</div>)}</div>
}

function Panel({ rule, onSaved, onDeleted }: { rule: Rule; onSaved: (r: Rule, message: string) => void; onDeleted: () => void }) {
  const { me, clusters } = useApp()
  const { draft: d, set } = useDraft(rule)
  const [tab, setTab] = useState<'edit' | 'history'>('edit')
  const [sure, setSure] = useState(false)
  const act = useAction()
  const editor = rule.id ? can(me, 'ROLE_EDITOR', rule.scope?.cluster, rule.scope?.namespace) : true
  const save = (e: FormEvent) => {
    e.preventDefault()
    setSure(false)
    act.run(async () => {
      const r = ruleOf(d, rule)
      onSaved(await call<Rule>(rule.id ? 'PUT' : 'POST', rule.id ? `rules/${rule.id}` : 'rules', {}, { rule: r, comment: d.comment }), `Saved “${r.name}”.`)
    })
  }
  const remove = () => (sure ? act.run(async () => { await call('DELETE', `rules/${rule.id}`, { revision: rule.revision, comment: d.comment }); onDeleted() }) : setSure(true))
  const cluster = <Field label="Cluster"><Choice value={d.cluster} onChange={cluster => set({ cluster })} options={[['', 'All clusters'], ...clusters.map(c => [c.name, c.name] as const)]} /></Field>
  return <section className="side col" aria-label="Selected rule">
    <h2 className="breaks">{rule.id ? rule.name : 'New rule'}</h2>
    <div className="tabs" role="group" aria-label="View"><button type="button" aria-pressed={tab === 'edit'} onClick={() => setTab('edit')}>{editor ? 'Edit' : 'Details'}</button>{rule.id && <button type="button" aria-pressed={tab === 'history'} onClick={() => setTab('history')}>History</button>}</div>
    {tab === 'history' ? <History rule={rule} editor={editor} onRestored={(r, from) => onSaved(r, `Restored the version from ${from}.`)} /> : <form onSubmit={save} noValidate><fieldset disabled={!editor} className="col">
      <div className="options two" role="group" aria-label="Action"><button type="button" className="blue" aria-pressed={d.action !== 'ACTION_DENY'} onClick={() => set({ action: 'ACTION_ALLOW' })}>Allow</button><button type="button" aria-pressed={d.action === 'ACTION_DENY'} onClick={() => set({ action: 'ACTION_DENY' })}>Deny</button></div>
      <Field label="Name"><input value={d.name} maxLength={253} onChange={e => set({ name: e.target.value })} /></Field>
      {!rule.id && cluster}
      <RuleFields draft={d} old={rule} set={set} />
      <details><summary>More options</summary><div className="col">
        {rule.id && cluster}
        <Field label="Direction"><Choice value={d.direction} onChange={direction => set({ direction })} options={[['DIRECTION_EGRESS', 'Outgoing'], ['DIRECTION_INGRESS', 'Incoming']]} /></Field>
        <Field label="Service account"><input value={d.account} placeholder="Any" onChange={e => set({ account: e.target.value })} /></Field>
        <Field label="Labels of the pods"><input value={d.labels} placeholder="app=web, tier=front" onChange={e => set({ labels: e.target.value })} /></Field>
        {rule.process && <Field label="Program"><input value={rule.process} readOnly /></Field>}
        <Field label="Why this rule exists"><input value={d.reason} onChange={e => set({ reason: e.target.value })} /></Field>
        <Field label="Comment for the history"><input value={d.comment} maxLength={1000} onChange={e => set({ comment: e.target.value })} /></Field>
      </div></details>
      <Problem>{act.error}</Problem>
      {editor && <div className="row"><button className="primary grow" disabled={act.busy}>Save rule</button>{rule.id && <button type="button" disabled={act.busy} onClick={remove}>{sure ? 'Delete for good?' : 'Delete'}</button>}</div>}
    </fieldset></form>}
  </section>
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
  return <Dialog title="Import rules" onClose={onClose}><form onSubmit={submit}>
    <p className="muted">Rules with the same cluster, namespace and name are changed. Rules that are not in the file stay.</p>
    <input ref={file} type="file" accept=".yaml,.yml" aria-label="File" onChange={async e => { const f = e.target.files?.[0]; if (f) { setContent(await f.text()); setPreview(undefined) } }} />
    <Field label="YAML"><textarea className="code" rows={14} spellCheck={false} value={content} onChange={e => { setContent(e.target.value); setPreview(undefined) }} required /></Field>
    <Field label="Comment for the history"><input value={comment} onChange={e => setComment(e.target.value)} maxLength={1000} /></Field>
    {preview && <div className="note" role="status"><p>{preview.created?.length ?? 0} new, {preview.updated?.length ?? 0} changed, {preview.unchanged ?? 0} unchanged, {preview.modes ?? 0} modes, {preview.exemptions ?? 0} settings of built-in rules.</p>
      <ul>{preview.created?.map(n => <li key={n}>New: {n}</li>)}{preview.updated?.map(n => <li key={n}>Changed: {n}</li>)}</ul></div>}
    <Problem>{act.error}</Problem>
    <footer><button type="button" onClick={onClose}>Cancel</button><button className="primary" disabled={act.busy}>{preview ? 'Import' : 'Check the file'}</button></footer>
  </form></Dialog>
}

export function Rules() {
  const { me, cluster } = useApp()
  const { data, error, reload } = useData<{ rules?: Rule[] }>('rules', { cluster }, 10000)
  const [filter, setFilter] = useState('')
  const [action, setAction] = useState<'all' | 'Allow' | 'Deny'>('all')
  // The panel keeps the rule as it was when it was opened. If somebody else changes it
  // meanwhile, the server refuses to save.
  const [open, setOpen] = useState<{ rule: Rule; turn: number } | undefined>(() => { const d = (history.state as { draft?: Rule } | null)?.draft; return d && { rule: d, turn: 0 } })
  const [importing, setImporting] = useState(false)
  const [done, setDone] = useState('')
  const act = useAction()
  const f = filter.trim().toLowerCase()
  const list = (data?.rules ?? []).filter(r => (action === 'all' || actionName(r) === action) && (!f || `${r.name} ${r.scope?.cluster} ${scopeText(r.scope)} ${peerText(r.peer)} ${portsText(r.ports)} ${r.reason}`.toLowerCase().includes(f)))
  const editor = me.grants?.some(g => g.role === 'ROLE_EDITOR' || g.role === 'ROLE_ADMIN')
  const show = (rule: Rule | undefined, message = '') => { history.replaceState(null, ''); setOpen(o => rule && { rule, turn: (o?.turn ?? 0) + 1 }); setDone(message) }
  useEffect(() => { if (!open && data?.rules?.length) setOpen({ rule: data.rules[0], turn: 0 }) }, [open, data])
  const download = () => act.run(async () => {
    const { content = '' } = await get<{ content?: string }>('export', { cluster })
    const a = document.createElement('a')
    a.href = URL.createObjectURL(new Blob([content], { type: 'application/yaml' }))
    a.download = `rules${cluster ? `-${cluster}` : ''}.yaml`
    a.click()
    URL.revokeObjectURL(a.href)
  })
  return <Page title="Rules" intro="A deny rule always wins over an allow rule." actions={<div className="row">
    {editor && <button type="button" onClick={() => setImporting(true)}>Import</button>}<button type="button" onClick={download} disabled={act.busy}>Export</button>
    {editor && <button type="button" className="primary" onClick={() => show({ scope: { cluster } })}>New rule</button>}</div>}>
    <Note>{done}</Note>
    <Problem>{error ?? act.error}</Problem>
    <div className="split">
      <section className="wide col" aria-label="All rules">
        <div className="search"><input type="search" aria-label="Find a rule" placeholder="Find a rule" value={filter} onChange={e => setFilter(e.target.value)} /><Segments label="Show" value={action} onChange={setAction} options={[['all', 'All'], ['Allow', 'Allow'], ['Deny', 'Deny']]} /></div>
        {!data ? !error && <Loading /> : !list.length ? <Empty title={data.rules?.length ? 'No rules match' : 'No rules yet'}>{data.rules?.length ? 'Try another word.' : 'Create one, or decide on a request under Approvals.'}</Empty>
          : <div className="scroll"><table className="t w660"><thead><tr><th scope="col" style={{ width: '30%' }}>Rule</th><th scope="col" style={{ width: '23%' }}>Applies to</th><th scope="col" style={{ width: '25%' }}>Destination</th><th scope="col" style={{ width: '10%' }}>Ports</th><th scope="col">Ends</th></tr></thead>
            <tbody>{list.map(r => {
              const on = open?.rule.id === r.id
              return <tr key={r.id} className={on ? 'open' : ended(r) ? 'ended' : undefined}>
                <th scope="row"><button type="button" className="whole" aria-pressed={on} onClick={() => show(r)}><Glyph look={r.action === 'ACTION_DENY' ? 'denied' : 'allowed'} /><span className="breaks"><strong>{r.name}</strong><br /><span className="muted small">{actionName(r)}</span></span></button></th>
                <td><div className="mono">{scopeText(r.scope)}</div><div className="muted small">{clusterName(r)}</div></td>
                <td className="mono">{directionName(r.direction) === 'from' && 'from '}{peerText(r.peer)}</td><td className="mono">{portsText(r.ports)}</td><td>{endsText(r)}</td></tr>
            })}</tbody></table></div>}
      </section>
      {open && <Panel key={`${open.rule.id} ${open.turn}`} rule={open.rule} onSaved={(r, m) => { show(r, m); reload() }} onDeleted={() => { show(undefined, `Deleted “${open.rule.name}”.`); reload() }} />}
    </div>
    {importing && <Import onClose={() => setImporting(false)} onDone={() => { setImporting(false); setDone('The rules are imported.'); reload() }} />}
  </Page>
}
