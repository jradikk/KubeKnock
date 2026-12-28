import { useMemo, useState } from 'react'
import { call, type Connection, type Mode, type ModeSetting, type WorkloadInfo } from './api'
import { ChooseCluster, Empty, Field, Link, Loading, Note, Page, Problem, Segments, can, count, many, upper, useAction, useApp, useData, wayText, workload } from './lib'

const modes = [['MODE_PERMISSIVE', 'Permissive'], ['MODE_RESTRICTIVE', 'Restrictive']] as const
type Set2 = 'MODE_PERMISSIVE' | 'MODE_RESTRICTIVE'
const word = (m?: Mode | '') => (m === 'MODE_RESTRICTIVE' ? 'restrictive' : m === 'MODE_PERMISSIVE' ? 'permissive' : 'mixed')
const same = (a: ModeSetting, b: ModeSetting) => (a.cluster ?? '') === (b.cluster ?? '') && (a.namespace ?? '') === (b.namespace ?? '') && a.workload?.kind === b.workload?.kind && a.workload?.name === b.workload?.name
const place = (t: ModeSetting) => (t.workload ? workload(t.workload, t.namespace) : t.namespace || `cluster ${t.cluster}`)
// inside says whether a is a narrower place within b.
const inside = (a: ModeSetting, b: ModeSetting) => !same(a, b) && (a.cluster ?? '') === (b.cluster ?? '') && !b.workload && (!b.namespace || a.namespace === b.namespace)

// commonMode is the mode that all these workloads have, or '' if they differ.
export function commonMode(list: WorkloadInfo[]): Set2 | '' {
  const all = new Set(list.filter(w => !w.unenforceable && !w.unmanaged).map(w => w.mode))
  return all.size === 1 ? ([...all][0] as Set2) : ''
}

// HowTo says how to put something under KubeKnock, which only a label can do.
function HowTo({ namespace }: { namespace?: string }) {
  return <><p>KubeKnock leaves everything alone that has no label. To manage a namespace:</p>
    <pre className="mono breaks">kubectl label namespace {namespace ?? '<name>'} kubeknock.io/managed=true</pre>
    <p>For a single workload, put the same label on its pod template. Add <span className="mono">kubeknock.io/mode=restrictive</span> to make it strict from the start.</p></>
}

// Ask shows what restrictive mode would have stopped, before it is switched on.
function Ask({ to, busy, onYes, onNo }: { to: ModeSetting; busy: boolean; onYes: (comment: string) => void; onNo: () => void }) {
  const [comment, setComment] = useState('')
  const { data, error } = useData<{ connections?: Connection[]; more?: boolean }>('connections', { cluster: to.cluster, namespace: to.namespace, workload: to.workload?.name, since: '604800s', blockedIfRestrictive: true, limit: 500 })
  // What is denied or held today stays so.
  const list = (data?.connections ?? []).filter(c => c.verdict !== 'VERDICT_DENIED' && c.verdict !== 'VERDICT_HELD' && (!to.workload || (c.workload?.name === to.workload.name && c.workload?.kind === to.workload.kind)))
  return <section className="side col tinted" aria-label="Before you switch">
    <div><h2 className="breaks">Switch {place(to)} to restrictive?</h2><p className="muted small">{!data ? '' : list.length ? 'In the last 7 days, these connections would have been held or blocked.' : 'In the last 7 days, nothing would have been held or blocked.'}</p></div>
    <Problem>{error}</Problem>
    {!data ? !error && <Loading /> : list.length > 0 && <ul className="lines hits">{list.map((c, i) => <li key={i}><div className="mono"><span className="name">{workload(c.workload, c.namespace)}</span><br /><span className="muted">{wayText(c)}</span></div>
      <div className="n"><strong className="num">{count(c.count)}</strong><br />{c.currentAction === 'ACTION_DENY' ? 'blocked' : 'held'}</div></li>)}</ul>}
    {data?.more && <p className="small">There are more than can be shown here.</p>}
    <Field label="Reason (optional)"><input value={comment} maxLength={1000} onChange={e => setComment(e.target.value)} /></Field>
    <div className="col tight"><button type="button" className="orange" disabled={busy || !data} onClick={() => onYes(comment)}>Switch to restrictive</button>
      <Link className="button" to={`/suggestions${to.namespace ? `?namespace=${encodeURIComponent(to.namespace)}` : ''}`}>Add rules first</Link>
      <button type="button" className="plain" onClick={onNo}>Cancel</button></div>
  </section>
}

export function Workloads() {
  const { me, clusters, cluster } = useApp()
  const where = cluster || (clusters.length === 1 ? clusters[0].name : '')
  const [filter, setFilter] = useState('')
  const [ask, setAsk] = useState<{ to: ModeSetting; send: Mode }>()
  const [done, setDone] = useState<{ text: string; keep: ModeSetting[] }>()
  const act = useAction()
  const { data, error, reload } = useData<{ workloads?: WorkloadInfo[] }>(where ? `clusters/${encodeURIComponent(where)}/workloads` : null, {}, 5000)
  const settings = useData<{ modes?: ModeSetting[] }>(where ? 'modes' : null, { cluster: where }, 5000)
  const own = settings.data?.modes ?? []
  const groups = useMemo(() => {
    const f = filter.trim().toLowerCase(), m = new Map<string, WorkloadInfo[]>()
    for (const w of data?.workloads ?? []) if (!w.unmanaged && (!f || workload(w.workload, w.namespace).toLowerCase().includes(f))) m.set(w.namespace!, [...(m.get(w.namespace!) ?? []), w])
    return [...m].sort(([a], [b]) => a.localeCompare(b))
  }, [data, filter])
  if (!where) return <Page title="Workloads" intro="Permissive lets connections without a rule through. Restrictive holds them until someone decides."><ChooseCluster page="Workloads" /></Page>

  const setting = (t: ModeSetting) => own.find(m => same(m, t))?.mode
  // What a place gets without a setting of its own.
  const inherited = (t: ModeSetting): Mode => (t.workload && setting({ cluster: where, namespace: t.namespace })) || (t.namespace && setting({ cluster: where })) || own.find(m => !m.cluster && !m.namespace)?.mode || 'MODE_PERMISSIVE'
  const everyOne = (data?.workloads ?? []).filter(w => !w.unmanaged)
  const alone = new Map<string, string[]>()
  for (const w of data?.workloads ?? []) if (w.unmanaged) alone.set(w.namespace!, [...(alone.get(w.namespace!) ?? []), workload(w.workload)])
  // A label is stronger than a setting, so a switch would do nothing.
  const byLabel = (t: ModeSetting) => {
    const list = everyOne.filter(w => !w.unenforceable && (!t.namespace || w.namespace === t.namespace) && (!t.workload || (w.workload?.kind === t.workload.kind && w.workload?.name === t.workload.name)))
    return list.length > 0 && list.every(w => w.modeFromLabel)
  }
  const stateOf = (t: ModeSetting): Set2 | '' => {
    if (t.workload) return (everyOne.find(w => w.namespace === t.namespace && w.workload?.kind === t.workload!.kind && w.workload?.name === t.workload!.name)?.mode ?? '') as Set2 | ''
    const list = everyOne.filter(w => !w.unenforceable && (!t.namespace || w.namespace === t.namespace))
    return list.length ? commonMode(list) : ((setting(t) ?? inherited(t)) as Set2)
  }
  const send = (t: ModeSetting, mode: Mode, comment = '') => act.run(async () => {
    await call('PUT', 'modes', {}, { mode: { ...t, mode }, comment })
    const now = mode === 'MODE_UNSPECIFIED' ? inherited(t) : mode
    setAsk(undefined)
    setDone({ text: `${upper(place(t))} is now ${word(now)}.`, keep: own.filter(m => inside(m, t) && m.mode !== now) })
    reload()
    settings.reload()
  })
  // Restrictive mode can stop traffic, so it is confirmed first. Permissive cannot.
  const change = (t: ModeSetting, mode: Mode) => { setDone(undefined); if ((mode === 'MODE_UNSPECIFIED' ? inherited(t) : mode) === 'MODE_RESTRICTIVE') setAsk({ to: t, send: mode }); else send(t, mode) }
  const follow = (keep: ModeSetting[]) => act.run(async () => {
    for (const m of keep) await call('PUT', 'modes', {}, { mode: { ...m, mode: 'MODE_UNSPECIFIED' }, comment: 'Follows the wider place' })
    setDone({ text: `${upper(many(keep.length, 'place'))} now ${keep.length === 1 ? 'follows' : 'follow'} too.`, keep: [] })
    reload()
    settings.reload()
  })
  const control = (t: ModeSetting) => <Segments mode label={`Mode for ${place(t)}`} value={stateOf(t)} onChange={m => change(t, m)} options={modes} disabled={act.busy || byLabel(t) || !can(me, 'ROLE_ADMIN', where, t.namespace)} />
  // Only worth showing where it makes a difference.
  const reset = (t: ModeSetting, wider: string) => !byLabel(t) && setting(t) && setting(t) !== inherited(t) && can(me, 'ROLE_ADMIN', where, t.namespace) && <button type="button" className="link small" disabled={act.busy} aria-label={`Use the mode of the ${wider} for ${place(t)}`} onClick={() => change(t, 'MODE_UNSPECIFIED')}>Use the {wider}’s mode</button>
  const asked = (t: ModeSetting) => !!ask && same(ask.to, t)

  return <Page title="Workloads" intro="Permissive lets connections without a rule through. Restrictive holds them until someone decides."
    actions={data && <div className="row"><span>Whole cluster: <strong>{word(stateOf({ cluster: where }))}</strong></span>{control({ cluster: where })}</div>}>
    {done && <Note>{done.text}{done.keep.length > 0 && <> {many(done.keep.length, 'place')} inside {done.keep.length === 1 ? 'keeps its' : 'keep their'} own mode: {done.keep.slice(0, 5).map(place).join(', ')}{done.keep.length > 5 && ' and more'}. <button type="button" className="link" disabled={act.busy} onClick={() => follow(done.keep)}>Change {done.keep.length === 1 ? 'it' : 'them'} too</button></>}</Note>}
    <Problem>{error ?? settings.error ?? act.error}</Problem>
    {!data ? !error && <Loading /> : !data.workloads?.length ? <Empty title="No workloads">The controller of this cluster has not reported any.</Empty> : <div className="split">
      <div className="wide col"><input type="search" aria-label="Find a workload" placeholder="Find a workload" value={filter} onChange={e => setFilter(e.target.value)} />
        {!everyOne.length ? <Empty title="Nothing is managed yet"><HowTo /></Empty> : !groups.length && <Empty title="No workloads match">Try another word.</Empty>}
        <div className="groups">{groups.map(([ns, list]) => {
          const t = { cluster: where, namespace: ns }
          return <section key={ns} aria-label={`Namespace ${ns}`} className={asked(t) ? 'group asked' : 'group'}>
            <header><h2>{ns} <span>{word(stateOf(t))}</span></h2><div className="row">{reset(t, 'cluster')}{control(t)}</div></header>
            {list.map(w => {
              const t = { cluster: where, namespace: ns, workload: w.workload }, covered = w.podsCovered ?? 0, pods = w.pods ?? 0, ok = !w.unenforceable && covered >= pods
              return <div key={`${w.workload?.kind}/${w.workload?.name}`} role="group" aria-label={workload(w.workload, ns)} className={`workload${asked(t) ? ' asked' : ''}${w.unenforceable ? ' bare' : ''}`}>
                <div className="id"><Link className="mono name" to={`/connections?namespace=${encodeURIComponent(ns)}&workload=${encodeURIComponent(w.workload?.name ?? '')}`} aria-label={`Connections of ${workload(w.workload, ns)}`}>{workload(w.workload)}</Link>
                  {!!w.pendingRequests && <div className="small"><Link to="/approvals">{w.pendingRequests} waiting for a decision</Link></div>}
                  {!w.unenforceable && <div>{reset(t, 'namespace')}</div>}
                  {w.modeFromLabel && <div className="muted small">Restrictive by label</div>}</div>
                <div className="guard"><div><svg className="glyph" aria-hidden="true" width="16" height="18" viewBox="0 0 16 18" fill={ok ? '#1D6FA5' : 'none'} stroke={ok ? '#1D6FA5' : '#C2500A'} strokeWidth="1.8" strokeLinejoin="round"><path d="M8 1.500l6 2v5c0 4-2.500 6.500-6 8-3.500-1.500-6-4-6-8v-5z" /></svg>
                  <span>{ok ? 'Protected' : w.unenforceable || !covered ? 'Not protected' : `${covered} of ${pods} pods protected`}</span></div>
                  {w.unenforceable && <div className="muted breaks">{w.unenforceable}</div>}</div>
                {!w.unenforceable && control(t)}</div>
            })}</section>
        })}</div>
        {alone.size > 0 && <section aria-label="Not managed" className="col"><h2>Not managed</h2>
          {everyOne.length > 0 && <HowTo />}
          <ul className="lines">{[...alone].sort(([a], [b]) => a.localeCompare(b)).map(([ns, names]) => <li key={ns}><div className="breaks"><span className="mono">{ns}</span> <span className="muted small">{names.slice(0, 5).join(', ')}{names.length > 5 && ` and ${count(names.length - 5)} more`}</span></div></li>)}</ul></section>}</div>
      {ask ? <Ask key={place(ask.to)} to={ask.to} busy={act.busy} onYes={c => send(ask.to, ask.send, c)} onNo={() => setAsk(undefined)} />
        : <section className="side col" aria-label="Before you switch"><h2>Before you switch</h2><p className="muted">Choose Restrictive for the cluster, a namespace or a workload. You’ll see here what would have been held or blocked in the last 7 days.</p></section>}
    </div>}
  </Page>
}
