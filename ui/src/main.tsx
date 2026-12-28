import { StrictMode, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { get, logout, setOnLogout, type Cluster, type Me } from './api'
import { Approvals } from './approvals'
import logo from './assets/logo.webp'
import { Connections } from './connections'
import { AppContext, Choice, Link, Loading, Page, Problem, can, person, useApp, useData } from './lib'
import { Consent, Door, Login } from './login'
import { OverviewPage } from './overview'
import { Rules } from './rules'
import { Settings } from './settings'
import './style.css'
import { Suggestions } from './suggestions'
import { Workloads } from './workloads'

const pages = [
  { path: '/', name: 'Overview', page: OverviewPage, icon: 'M3 15V9M7 15V4M11 15v-8M15 15v-4' },
  { path: '/approvals', name: 'Approvals', page: Approvals, icon: 'M1.500 9H8M11 2v14M15 2v14' },
  { path: '/connections', name: 'Connections', page: Connections, icon: 'M2 6h13M12 3l3 3-3 3M16 12H3M6 9l-3 3 3 3' },
  { path: '/rules', name: 'Rules', page: Rules, icon: 'M3 4h12M3 9h12M3 14h7' },
  { path: '/suggestions', name: 'Suggestions', page: Suggestions, icon: 'M3 15l1-4 8-8 3 3-8 8-4 1zM10 5l3 3' },
  { path: '/workloads', name: 'Workloads', page: Workloads, icon: 'M9 2l6 3.500v7L9 16l-6-3.500v-7L9 2zM3 5.500L9 9l6-3.500M9 9v7' },
  { path: '/settings', name: 'Settings', page: Settings, icon: 'M2 5h8M14 5h2M12 3v4M2 13h2M8 13h8M6 11v4' },
]
const roleNames = [['ROLE_ADMIN', 'administrator'], ['ROLE_EDITOR', 'editor'], ['ROLE_APPROVER', 'approver'], ['ROLE_VIEWER', 'viewer']] as const

function roleText(me: Me) {
  for (const [role, name] of roleNames) {
    if (can(me, role)) return role === 'ROLE_ADMIN' ? 'Full administrator' : `${name[0].toUpperCase()}${name.slice(1)} everywhere`
    if (me.grants?.some(g => g.role === role)) return `${name[0].toUpperCase()}${name.slice(1)} in some places`
  }
  return 'No role yet'
}

function Menu({ path }: { path: string }) {
  const { me, clusters, cluster, setCluster } = useApp()
  const { data } = useData<{ pending?: number }>(me.grants?.length ? 'requests' : null, { cluster, limit: 1 }, 5000)
  const leave = async () => { await logout(); location.assign('/') }
  return <div className="menu">
    <div className="brand"><img src={logo} width="40" height="40" alt="" />KubeKnock</div>
    <div className="field cluster"><label htmlFor="cluster">Cluster</label><Choice id="cluster" value={cluster} onChange={setCluster} options={[['', 'All clusters'], ...clusters.map(c => [c.name, c.name] as const)]} /></div>
    <nav className="pages" aria-label="Pages">{pages.map(p => <Link key={p.path} to={p.path} aria-current={p.path === path ? 'page' : undefined}>
      <svg aria-hidden="true" width="18" height="18" viewBox="0 0 18 18" fill="none" stroke="currentColor" strokeWidth="1.6"><path d={p.icon} /></svg><span>{p.name}</span>
      {p.path === '/approvals' && !!data?.pending && <span className="badge" aria-label={`${data.pending} waiting`}>{data.pending}</span>}</Link>)}</nav>
    <div className="who">Signed in as <strong>{person(me.name)}</strong><br />{roleText(me)}<br /><button type="button" className="link" onClick={leave}>Log out</button></div>
  </div>
}

function Main() {
  const [me, setMe] = useState<Me | null>()
  const [clusters, setClusters] = useState<Cluster[]>([])
  const [path, setPath] = useState(location.pathname)
  const [visit, setVisit] = useState(0) // a new visit starts a page afresh
  const shown = useRef(location.pathname + location.search)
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
    const back = () => {
      const now = location.pathname + location.search
      if (now === shown.current) return // only a jump within the page
      shown.current = now
      setPath(location.pathname)
      setVisit(v => v + 1)
    }
    addEventListener('popstate', back)
    return () => removeEventListener('popstate', back)
  }, [load])
  const app = useMemo(() => ({
    me: me ?? {}, clusters, cluster, reloadClusters: load,
    setCluster: (c: string) => { localStorage.setItem('cluster', c); choose(c) },
    go: (to: string, state?: unknown) => { history.pushState(state ?? null, '', to); shown.current = location.pathname + location.search; setPath(location.pathname); setVisit(v => v + 1); if (!to.includes('#')) scrollTo(0, 0) },
  }), [me, clusters, cluster, load])
  if (me === null) return <Login onDone={load} />
  if (me === undefined) return <Door>{error ? <><Problem>{error}</Problem><button type="button" onClick={load}>Try again</button></> : <Loading />}</Door>
  if (path === '/oauth/authorize') return <Consent me={me} />
  const Shown = pages.find(p => p.path === path)?.page
  return <AppContext value={app}><div className="layout"><Menu path={path} />
    {!me.grants?.length ? <Page title="No access yet"><p>You are logged in as {person(me.name)}, but nobody has given you a role. Ask an administrator of KubeKnock.</p></Page>
      : Shown ? <Shown key={`${path} ${cluster} ${visit}`} /> : <Page title="Page not found"><p><Link to="/">Go to the overview</Link></p></Page>}
  </div></AppContext>
}

createRoot(document.getElementById('root')!).render(<StrictMode><Main /></StrictMode>)
