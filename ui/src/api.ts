// The types of the public API that the screens use. Numbers of 64 bits arrive as text.
export type Action = 'ACTION_UNSPECIFIED' | 'ACTION_ALLOW' | 'ACTION_DENY'
export type Direction = 'DIRECTION_UNSPECIFIED' | 'DIRECTION_EGRESS' | 'DIRECTION_INGRESS'
export type Protocol = 'PROTOCOL_UNSPECIFIED' | 'PROTOCOL_TCP' | 'PROTOCOL_UDP'
export type Mode = 'MODE_UNSPECIFIED' | 'MODE_PERMISSIVE' | 'MODE_RESTRICTIVE'
export type Verdict = 'VERDICT_UNSPECIFIED' | 'VERDICT_ALLOWED' | 'VERDICT_DENIED' | 'VERDICT_HELD' | 'VERDICT_OBSERVED'
export type Role = 'ROLE_UNSPECIFIED' | 'ROLE_VIEWER' | 'ROLE_APPROVER' | 'ROLE_EDITOR' | 'ROLE_ADMIN'

export interface Workload { kind?: string; name?: string }
export interface ObjectRef { namespace?: string; name?: string }
export interface Peer {
  any?: boolean
  workload?: { namespace?: string; workload?: Workload }
  service?: ObjectRef
  namespace?: string
  hostname?: string
  cidr?: string
}
export interface PeerInfo { address?: string; hostnames?: string[]; namespace?: string; workload?: Workload; services?: ObjectRef[]; backends?: { namespace?: string; workload?: Workload; port?: number }[] }
export interface Port { protocol?: Protocol; port?: number }
export interface Scope { cluster?: string; namespace?: string; workload?: Workload; serviceAccount?: string; matchLabels?: Record<string, string> }
export interface Rule {
  id?: string; name?: string; scope?: Scope; direction?: Direction; peer?: Peer; ports?: Port[]; process?: string; action?: Action
  expiresAt?: string; reason?: string; author?: string; source?: string; createdAt?: string; updatedAt?: string; revision?: string
}
export interface Revision { revision?: string; author?: string; comment?: string; at?: string; before?: Rule; after?: Rule }
export interface Request {
  id: string; cluster?: string; namespace?: string; workload?: Workload; direction?: Direction; protocol?: Protocol; port?: number
  peer?: Peer; lastPeer?: PeerInfo; process?: string; attempts?: string; firstSeen?: string; lastSeen?: string; state?: string
  decidedBy?: string; decidedAt?: string; comment?: string; ruleId?: string; workloadGone?: boolean
}
export interface Connection {
  cluster?: string; namespace?: string; workload?: Workload; direction?: Direction; protocol?: Protocol; port?: number
  peer?: Peer; lastPeer?: PeerInfo; verdict?: Verdict; count?: string; firstSeen?: string; lastSeen?: string; ruleId?: string
  currentAction?: Action; currentRuleId?: string; currentRuleName?: string
}
export interface WorkloadInfo {
  namespace?: string; workload?: Workload; pods?: number; mode?: Mode; unenforceable?: string
  podsCovered?: number; agentMode?: string; pendingRequests?: number; unmanaged?: boolean; modeFromLabel?: boolean
}
export interface ModeSetting { cluster?: string; namespace?: string; workload?: Workload; mode?: Mode }
export interface ExemptionSetting { exemption?: string; cluster?: string; namespace?: string; workload?: Workload; enabled?: boolean }
export interface Cluster { name: string; issuer?: string; jwks?: string; agentNamespace?: string; agentServiceAccount?: string; controllerServiceAccount?: string }
export interface Agent { identity?: string; version?: string; lastSeen?: string; podsProtected?: number; podsFailed?: number; rulesRestored?: string }
export interface Grant { user?: string; group?: string; cluster?: string; namespace?: string; role?: Role }
export interface Me { name?: string; grants?: Grant[] }
export interface AuditEntry { id?: string; at?: string; actor?: string; action?: string; target?: string; detail?: Record<string, unknown> }
export interface Overview {
  totals?: { verdict?: Verdict; count?: string }[]
  hours?: { hour?: string; verdict?: Verdict; count?: string }[]
  topTalkers?: { cluster?: string; namespace?: string; workload?: Workload; count?: string; stopped?: string }[]
  pendingRequests?: number
  clusters?: ClusterHealth[]
  step?: string // seconds, for example "3600s"
}
export interface ClusterHealth {
  cluster?: string; agents?: number; agentsSilent?: number; podsProtected?: number; podsFailed?: number
  agentList?: { name?: string; lastSeen?: string; silent?: boolean }[]
}
export type AlertKind = 'ALERT_KIND_REQUEST_WAITING' | 'ALERT_KIND_AGENT_SILENT' | 'ALERT_KIND_DENIED_JUMP' | 'ALERT_KIND_RESTRICTIVE_OFF' | 'ALERT_KIND_RULE_ENDING'
export interface Alert { kind: AlertKind; enabled?: boolean; limit?: number; destinationId?: string }
export type DestinationType = 'ALERT_DESTINATION_TYPE_WEBHOOK' | 'ALERT_DESTINATION_TYPE_MATRIX'
export interface Destination {
  id?: string; name?: string; type?: DestinationType; url?: string; room?: string; secret?: string; hasSecret?: boolean
  lastSent?: string; lastFailed?: string; error?: string
}
export interface Alerts { alerts?: Alert[]; destinations?: Destination[]; repeatAfter?: string }
export interface ConnectedApp { id: string; name?: string; user?: string; scopes?: string[]; createdAt?: string; lastUsed?: string; expiresAt?: string }
export interface Suggestion { rule?: Rule; connections?: string; lastSeen?: string }

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message) }
}

type Query = Record<string, string | number | boolean | undefined>

let onLogout = () => {}
export const setOnLogout = (fn: () => void) => { onLogout = fn }

// Servers refuse changes without this header, because other sites cannot send it.
const headers = { 'X-Requested-With': 'KubeKnock', 'Content-Type': 'application/json' }

export async function call<T>(method: string, path: string, query: Query = {}, body?: unknown, signal?: AbortSignal): Promise<T> {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(query)) if (v !== undefined && v !== '' && v !== false) q.set(k, String(v))
  const r = await fetch(`/api/v1/${path}${q.size ? `?${q}` : ''}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), signal })
  if (r.status === 401) onLogout()
  const text = await r.text()
  let data: unknown
  try { data = text ? JSON.parse(text) : {} } catch { data = {} }
  if (!r.ok) throw new ApiError(r.status, (data as { message?: string }).message || `The server answered ${r.status}`)
  return data as T
}
export const get = <T,>(path: string, query?: Query, signal?: AbortSignal) => call<T>('GET', path, query, undefined, signal)

export interface LoginMethods { oidc?: boolean; token?: boolean }
export const loginMethods = async () => (await (await fetch('/auth/methods')).json()) as LoginMethods
export async function loginWithToken(login: string, token: string) {
  const r = await fetch('/auth/token', { method: 'POST', headers, body: JSON.stringify({ login, token }) })
  if (r.status === 401) throw new Error('This login and password do not match. The administrator logs in as admin, with the token from the installation as the password.')
  if (!r.ok) throw new Error('The login did not work.')
}
export const logout = () => fetch('/auth/logout', { method: 'POST', headers })

// --- an application asks for access (OAuth)
export type AppScope = 'read' | 'decide' | 'write'
export interface AppRequest { name?: string; site?: string; redirect_host?: string; local?: boolean; scopes?: AppScope[]; days?: number; hours?: number }
async function answer<T>(r: Response): Promise<T> {
  if (r.status === 401) onLogout()
  const data = await r.json().catch(() => ({})) as T & { message?: string }
  if (!r.ok) throw new ApiError(r.status, data.message || `The server answered ${r.status}`)
  return data
}
export const appRequest = async (query: string) => answer<AppRequest>(await fetch(`/oauth/details${query}`, { headers }))
export const answerApp = async (query: string, scope: AppScope | '') => (await answer<{ redirect: string }>(await fetch('/oauth/consent', { method: 'POST', headers, body: JSON.stringify({ query: query.replace(/^\?/, ''), scope }) }))).redirect
