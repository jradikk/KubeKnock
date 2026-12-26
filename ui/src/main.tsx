import { StrictMode, useCallback, useEffect, useMemo, useState, type FormEvent } from 'react'
import { createRoot } from 'react-dom/client'
import { get, loginMethods, loginWithToken, logout, setOnLogout, type Cluster, type LoginMethods, type Me } from './api'
import { Approvals } from './approvals'
import { Connections } from './connections'
import { AppContext, Choice, Field, Problem, useAction, useApp, useData } from './lib'
import { OverviewPage } from './overview'
import { Rules } from './rules'
import { Settings } from './settings'
import { Suggestions } from './suggestions'
import './style.css'
import { Workloads } from './workloads'

const screens = [
  { path: '/', name: 'Overview', page: OverviewPage },
  { path: '/approvals', name: 'Approvals', page: Approvals },
  { path: '/connections', name: 'Connections', page: Connections },
  { path: '/rules', name: 'Rules', page: Rules },
  { path: '/suggestions', name: 'Suggestions', page: Suggestions },
  { path: '/workloads', name: 'Workloads', page: Workloads },
  { path: '/settings', name: 'Settings', page: Settings },
]

function Login({ onDone }: { onDone: () => void }) {
  const [methods, setMethods] = useState<LoginMethods>()
  const [token, setToken] = useState('')
  const act = useAction()
  useEffect(() => { act.run(async () => setMethods(await loginMethods())) }, [])
  const submit = async (e: FormEvent) => { e.preventDefault(); if (await act.run(() => loginWithToken(token.trim()))) onDone() }
  return <main className="login">
    <h1>KubeKnock</h1>
    {methods?.oidc && <a className="button primary" href={`/auth/login?to=${encodeURIComponent(location.pathname + location.search)}`}>Log in</a>}
    {methods?.token && <form onSubmit={submit}>
      <Field label="Administrator token" hint="From the Secret that the installation created."><input type="password" autoComplete="off" value={token} onChange={e => setToken(e.target.value)} required /></Field>
      <button className={methods.oidc ? '' : 'primary'} disabled={act.busy}>Log in with the token</button>
    </form>}
    <Problem>{act.error}</Problem>
  </main>
}

function Nav({ path }: { path: string }) {
  const { me, clusters, cluster, setCluster, go } = useApp()
  const { data } = useData<{ pending?: number }>('requests', { cluster, limit: 1 }, 5000)
  const leave = async () => { await logout(); location.assign('/') }
  return <nav aria-label="Main">
    <strong className="brand">KubeKnock</strong>
    <Choice label="Cluster" value={cluster} onChange={setCluster} options={[['', 'All clusters'], ...clusters.map(c => [c.name, c.name] as [string, string])]} />
    <ul>{screens.map(s => <li key={s.path}><a href={s.path} aria-current={s.path === path ? 'page' : undefined} onClick={e => { if (!e.metaKey && !e.ctrlKey) { e.preventDefault(); go(s.path) } }}>
      {s.name}{s.path === '/approvals' && !!data?.pending && <span className="badge" aria-label={`${data.pending} pending`}>{data.pending}</span>}</a></li>)}</ul>
    <footer><span title={me.name}>{me.name}</span><button className="plain" onClick={leave}>Log out</button></footer>
  </nav>
}

function Main() {
  const [me, setMe] = useState<Me | null>()
  const [clusters, setClusters] = useState<Cluster[]>([])
  const [path, setPath] = useState(location.pathname)
  const [cluster, choose] = useState(localStorage.getItem('cluster') ?? '')
  const [error, setError] = useState<string>()
  const load = useCallback(async () => {
    try {
      const [m, c] = await Promise.all([get<Me>('whoami'), get<{ clusters?: Cluster[] }>('clusters')])
      setClusters(c.clusters ?? [])
      choose(old => (c.clusters?.some(x => x.name === old) ? old : ''))
      setMe(m)
      setError(undefined)
    } catch (e) { setError((e as Error).message) }
  }, [])
  useEffect(() => {
    setOnLogout(() => setMe(null))
    load()
    const back = () => setPath(location.pathname)
    addEventListener('popstate', back)
    return () => removeEventListener('popstate', back)
  }, [load])
  const app = useMemo(() => ({
    me: me ?? {}, clusters, cluster, reloadClusters: load,
    setCluster: (c: string) => { localStorage.setItem('cluster', c); choose(c) },
    go: (to: string, state?: unknown) => { history.pushState(state ?? null, '', to); setPath(new URL(to, location.href).pathname); scrollTo(0, 0) },
  }), [me, clusters, cluster, load])
  if (me === null) return <Login onDone={load} />
  if (me === undefined) return <main className="login">{error ? <><Problem>{error}</Problem><button onClick={load}>Try again</button></> : <p role="status">Loading…</p>}</main>
  const Screen = screens.find(s => s.path === path)?.page
  return <AppContext value={app}><div className="layout"><Nav path={path} />
    {!me.grants?.length ? <main><h1>No access yet</h1><p>You are logged in as {me.name}, but nobody has given you a role. Ask an administrator of KubeKnock.</p></main>
      : Screen ? <Screen key={path + cluster} /> : <main><h1>Page not found</h1><p><a href="/">Go to the overview</a></p></main>}
  </div></AppContext>
}

createRoot(document.getElementById('root')!).render(<StrictMode><Main /></StrictMode>)
