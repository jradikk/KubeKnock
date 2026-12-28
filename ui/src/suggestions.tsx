import { useState } from 'react'
import { call, type Suggestion } from './api'
import { ChooseCluster, Empty, Glyph, Link, Loading, Note, Page, Problem, can, count, fullTime, many, useAction, useApp, useData } from './lib'
import { RuleFields, draftOf, ruleOf, type Draft } from './rulefields'

const keyOf = (s: Suggestion) => `${s.rule?.scope?.namespace}/${s.rule?.name}`

export function Suggestions() {
  const { me, clusters, cluster } = useApp()
  const where = cluster || (clusters.length === 1 ? clusters[0].name : '')
  const namespace = new URLSearchParams(location.search).get('namespace') ?? ''
  const { data, error, reload } = useData<{ suggestions?: Suggestion[]; more?: boolean }>(where ? 'suggestions' : null, { cluster: where, namespace, since: '604800s' })
  const [drafts, setDrafts] = useState<Record<string, Draft>>({})
  const [picked, setPicked] = useState<Set<string>>(new Set())
  const [open, setOpen] = useState('')
  const [done, setDone] = useState('')
  const [problems, setProblems] = useState<string[]>([])
  const act = useAction()
  const list = data?.suggestions ?? [], mine = list.filter(s => can(me, 'ROLE_EDITOR', where, s.rule?.scope?.namespace)), chosen = mine.filter(s => picked.has(keyOf(s)))
  const draft = (s: Suggestion) => drafts[keyOf(s)] ?? draftOf(s.rule!)
  const every = mine.length > 0 && chosen.length === mine.length
  const toggle = (k: string) => { setDone(''); setPicked(p => { const n = new Set(p); if (!n.delete(k)) n.add(k); return n }) }
  const save = () => act.run(async () => {
    const bad: string[] = [], left = new Set<string>()
    for (const s of chosen) {
      try { await call('POST', 'rules', {}, { rule: ruleOf(draft(s), s.rule!), comment: 'From a suggestion' }) } catch (e) { bad.push(`${draft(s).applies} to ${draft(s).peer}: ${(e as Error).message}`); left.add(keyOf(s)) }
    }
    const n = chosen.length - bad.length
    setProblems(bad)
    setPicked(left)
    setOpen('')
    setDone(n ? `Saved ${many(n, 'rule')} in ${where}.` : '')
    reload()
  })
  const groups = [...new Set(list.map(s => s.rule?.scope?.namespace ?? ''))].sort()
  return <Page title="Suggestions" intro="Draft rules for traffic that passed without a rule. Nothing is saved until you save it."
    actions={mine.length > 0 && <div className="row"><button type="button" onClick={() => setPicked(every ? new Set() : new Set(mine.map(keyOf)))}>{every ? 'Clear selection' : 'Select all'}</button><button type="button" className="primary" disabled={act.busy || !chosen.length} onClick={save}>{chosen.length ? `Save ${many(chosen.length, 'rule')}` : 'Save rules'}</button></div>}>
    <Note>{done}</Note>
    <Problem>{error}</Problem>
    {problems.length > 0 && <Problem><ul>{problems.map(p => <li key={p}>{p}</li>)}</ul></Problem>}
    {!where ? <ChooseCluster page="Suggestions" /> : !data ? !error && <Loading /> : !list.length ? <Empty title={`No suggestions for this ${namespace ? 'namespace' : 'cluster'}`}>Drafts appear when traffic passes without a rule.</Empty> : <>
      <p className="muted small">Check each one: a rule also allows what should not have happened.{data.more && ' There was more traffic than could be read. Come back after saving these.'}</p>
      <div className="groups">{groups.map(ns => <section key={ns} aria-label={`Namespace ${ns}`}><h2 className="group-name">{ns}</h2>{list.filter(s => (s.rule?.scope?.namespace ?? '') === ns).map(s => {
        const k = keyOf(s), d = draft(s), may = mine.includes(s), incoming = d.direction === 'DIRECTION_INGRESS', port = <span className="muted">:{d.ports || 'Any'}</span>
        return <div key={k} className={open === k ? 'draft open' : 'draft'}>
          <div className="line"><label className="check pick"><input type="checkbox" aria-label={`Select ${d.applies} ${incoming ? 'from' : 'to'} ${d.peer}`} checked={picked.has(k) && may} disabled={!may} onChange={() => toggle(k)} /></label>
            <div className="what mono">{incoming ? <><span>{d.peer}</span><Glyph look="draft" /><span><span className="name">{d.applies}</span>{port}</span></>
              : <><span className="name">{d.applies}</span><Glyph look="draft" /><span>{d.peer}{port}</span></>}</div>
            <span className="seen muted small" title={`Last seen ${fullTime(s.lastSeen)}`}>{count(s.connections)} {s.connections === '1' ? 'connection' : 'connections'}, 7 days</span>
            {may && <button type="button" aria-expanded={open === k} onClick={() => setOpen(open === k ? '' : k)}>{open === k ? 'Done' : 'Edit'}</button>}</div>
          {open === k && <div className="fields"><RuleFields draft={d} old={s.rule!} set={p => setDrafts(all => ({ ...all, [k]: { ...(all[k] ?? d), ...p } }))} /></div>}
        </div>
      })}</section>)}</div></>}
    {where && namespace && <p className="small">Only the namespace {namespace} is shown. <Link to="/suggestions">Show all namespaces</Link></p>}
  </Page>
}
