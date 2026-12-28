import { useState } from 'react'
import type { Action, Direction, Peer, Port, Rule, Scope } from './api'
import { Choice, Field, peerText, portsText, scopeText, when, type Options } from './lib'

// People write rules as short text: "shop/web", "api.example.com", "443, UDP 53".
// These functions turn the text into a rule and back.

const isAddress = (s: string) => /^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(s) || (/^[0-9a-f:.]+(\/\d{1,3})?$/i.test(s) && s.split(':').length > 2)
const everything = /^(\*|\*\/\*|any|anything|any address|every workload|everything|all)$/i
// namesOne says whether the text names one workload or Service, so that its kind matters.
export const namesOne = (s: string) => { const t = s.trim(); return !isAddress(t) && /^[^/\s]+\/[^/\s*]+$/.test(t) }

export function parsePorts(s: string): Port[] {
  if (/^\s*(any|all|\*)?\s*$/i.test(s)) return []
  return s.split(',').map(x => x.trim()).filter(Boolean).map(x => {
    const m = /^(tcp|udp)?\s*[/ :]?\s*(\d+)?$/i.exec(x), port = Number(m?.[2] ?? 0)
    if (!m || (m[2] && (port < 1 || port > 65535))) throw new Error(`“${x}” is not a port. Write for example: 443, UDP 53`)
    return { protocol: m[1]?.toUpperCase() === 'UDP' ? 'PROTOCOL_UDP' : 'PROTOCOL_TCP', port }
  })
}

export function parseLabels(s: string) {
  const out: Record<string, string> = {}
  for (const x of s.split(',').map(x => x.trim()).filter(Boolean)) {
    const i = x.indexOf('=')
    if (i < 1) throw new Error(`“${x}” is not a label. Write for example: app=web, tier=front`)
    out[x.slice(0, i).trim()] = x.slice(i + 1).trim()
  }
  return out
}

export function parseScope(s: string, kind: string): Pick<Scope, 'namespace' | 'workload'> {
  const t = s.trim()
  if (!t) throw new Error('Fill in who the rule applies to. Write * for every workload.')
  if (everything.test(t)) return {}
  const m = /^([^/\s]+)(?:\/([^/\s]+))?$/.exec(t)
  if (!m || m[1] === '*') throw new Error(`“${t}” is not a workload. Write namespace/name, or namespace/* for all in a namespace.`)
  return !m[2] || m[2] === '*' ? { namespace: m[1] } : { namespace: m[1], workload: { kind, name: m[2] } }
}

function parsePeer(s: string, kind: string): Peer {
  const t = s.trim()
  if (!t) throw new Error('Fill in the destination. Write * for any address.')
  if (everything.test(t)) return { any: true }
  if (isAddress(t)) return { cidr: t.includes('/') ? t : `${t}/${t.includes(':') ? 128 : 32}` }
  const m = /^([^/\s]+)\/([^/\s]+)$/.exec(t)
  if (m) return m[2] === '*' ? { namespace: m[1] } : kind === 'Service' ? { service: { namespace: m[1], name: m[2] } } : { workload: { namespace: m[1], workload: { kind, name: m[2] } } }
  if (/[/\s]/.test(t)) throw new Error(`“${t}” is not a destination. Write a host name, an address, or namespace/name.`)
  return { hostname: t }
}

export interface Draft {
  name: string; action: Action; applies: string; appliesKind: string; peer: string; peerKind: string; ports: string; ends: string; until: string
  cluster: string; direction: Direction; account: string; labels: string; reason: string; comment: string
}

const pad = (n: number) => String(n).padStart(2, '0')
function localTime(t: string | number) {
  const d = new Date(t)
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

export function draftOf(r: Rule): Draft {
  const s = r.scope ?? {}, isNew = !r.id && !r.peer
  return {
    name: r.name ?? '', action: r.action ?? 'ACTION_ALLOW', applies: isNew && !s.namespace ? '' : scopeText(s), appliesKind: s.workload?.kind ?? 'Deployment',
    peer: r.peer ? peerText(r.peer) : '', peerKind: r.peer?.workload?.workload?.kind ?? 'Service', ports: isNew ? '' : portsText(r.ports),
    ends: r.expiresAt ? 'keep' : 'never', until: localTime(r.expiresAt ?? Date.now() + 86400_000),
    cluster: s.cluster ?? '', direction: r.direction ?? 'DIRECTION_EGRESS', account: s.serviceAccount ?? '',
    labels: Object.entries(s.matchLabels ?? {}).map(([k, v]) => `${k}=${v}`).join(', '), reason: r.reason ?? '', comment: '',
  }
}

// ruleOf keeps from the old rule what the form does not show.
export function ruleOf(d: Draft, old: Rule): Rule {
  if (!d.name.trim()) throw new Error('Fill in the name.')
  const until = () => { const t = new Date(d.until); if (isNaN(+t)) throw new Error('Choose the time when the rule ends.'); return t.toISOString() }
  return {
    id: old.id, revision: old.revision, process: old.process,
    name: d.name.trim(), action: d.action, direction: d.direction, reason: d.reason,
    scope: { cluster: d.cluster, ...parseScope(d.applies, d.appliesKind), serviceAccount: d.account.trim(), matchLabels: parseLabels(d.labels) },
    peer: d.peer === peerText(old.peer) && d.peerKind === draftOf(old).peerKind ? old.peer : parsePeer(d.peer, d.peerKind),
    ports: parsePorts(d.ports),
    expiresAt: d.ends === 'never' ? undefined : d.ends === 'keep' ? old.expiresAt : d.ends === 'choose' ? until() : new Date(Date.now() + Number(d.ends) * 1000).toISOString(),
  }
}

const kinds = ['Deployment', 'StatefulSet', 'DaemonSet', 'Job', 'CronJob', 'ReplicaSet', 'Pod']
const kindOptions = (now: string, service: boolean): Options<string> => {
  const all = service ? ['Service', ...kinds] : kinds
  return (all.includes(now) ? all : [now, ...all]).map(k => [k, k])
}

// RuleFields are the fields that a rule and a suggestion have in common.
export function RuleFields({ draft: d, old, set }: { draft: Draft; old: Rule; set: (d: Partial<Draft>) => void }) {
  const ends: Options<string> = [...(old.expiresAt ? [['keep', when(old.expiresAt, true)] as const] : []), ['never', 'Never'], ['3600', 'In 1 hour'], ['86400', 'In 1 day'], ['604800', 'In 7 days'], ['2592000', 'In 30 days'], ['choose', 'Choose a time…']]
  const from = d.direction === 'DIRECTION_INGRESS'
  return <>
    <div className="field"><Field label="Applies to"><input value={d.applies} placeholder="shop/web, shop/* or *" onChange={e => set({ applies: e.target.value })} /></Field>
      {namesOne(d.applies) && <Choice label="Kind of the workload" value={d.appliesKind} onChange={appliesKind => set({ appliesKind })} options={kindOptions(d.appliesKind, false)} />}</div>
    <div className="field"><Field label={from ? 'Comes from' : 'Destination'}><input value={d.peer} placeholder="api.example.com, 192.0.2.0/24 or shop/db" onChange={e => set({ peer: e.target.value })} /></Field>
      {namesOne(d.peer) && <Choice label={from ? 'Kind of the source' : 'Kind of the destination'} value={d.peerKind} onChange={peerKind => set({ peerKind })} options={kindOptions(d.peerKind, true)} />}</div>
    <Field label="Ports"><input value={d.ports} placeholder="Any" onChange={e => set({ ports: e.target.value })} /></Field>
    <div className="field"><Field label="Ends"><Choice value={d.ends} onChange={ends => set({ ends })} options={ends} /></Field>
      {d.ends === 'choose' && <input type="datetime-local" aria-label="Ends at" value={d.until} onChange={e => set({ until: e.target.value })} />}</div>
  </>
}

export function useDraft(rule: Rule) {
  const [draft, change] = useState(() => draftOf(rule))
  return { draft, set: (p: Partial<Draft>) => change(d => ({ ...d, ...p })) }
}
