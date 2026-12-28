import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { answerApp, appRequest, loginMethods, loginWithToken, type AppRequest, type AppScope, type LoginMethods, type Me } from './api'
import logo from './assets/logo.webp'
import { Field, Loading, Problem, can, person, useAction } from './lib'

export const Door = ({ children, wider }: { children: ReactNode; wider?: boolean }) => <div className="door">
  <main><div className={wider ? 'wider' : undefined}>{children}</div></main>
  <div className="logo"><img src={logo} width="580" height="580" alt="KubeKnock" /></div>
</div>

export function Login({ onDone }: { onDone: () => void }) {
  const [methods, setMethods] = useState<LoginMethods>()
  const [login, setLogin] = useState('')
  const [password, setPassword] = useState('')
  const [shown, setShown] = useState(false)
  const [missing, setMissing] = useState('')
  const act = useAction()
  useEffect(() => { document.title = 'Log in · KubeKnock'; act.run(async () => setMethods(await loginMethods())) }, [])
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const m = !login.trim() && !password ? 'Enter your login and password.' : !login.trim() ? 'Enter your login.' : !password ? 'Enter your password.' : ''
    setMissing(m)
    if (!m && await act.run(() => loginWithToken(login.trim(), password.trim()))) onDone()
  }
  const both = methods?.oidc && methods.token
  return <Door>
    <h1>Log in to KubeKnock</h1>
    <Problem>{missing || act.error}</Problem>
    {methods?.token && <form onSubmit={submit} noValidate>
      <Field label="Login"><input autoComplete="username" autoCapitalize="none" spellCheck={false} value={login} onChange={e => setLogin(e.target.value)} /></Field>
      <div className="field"><label htmlFor="password">Password</label><div className="password">
        <input id="password" type={shown ? 'text' : 'password'} autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)} />
        <button type="button" aria-label={shown ? 'Hide the password' : 'Show the password'} onClick={() => setShown(!shown)}>{shown ? 'Hide' : 'Show'}</button></div></div>
      <button className="dark" disabled={act.busy}>Log in</button>
    </form>}
    {both && <div className="or">or</div>}
    {methods?.oidc && <a className="button" href={`/auth/login?to=${encodeURIComponent(location.pathname + location.search)}`}>
      <svg aria-hidden="true" width="20" height="20" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8"><circle cx="6.500" cy="13.500" r="4" /><path d="M9.500 10.500L17.500 2.500M13.500 6.500l3 3" /></svg>Continue with SSO</a>}
  </Door>
}

const levels: { scope: AppScope; role: 'ROLE_VIEWER' | 'ROLE_APPROVER' | 'ROLE_EDITOR'; title: string; text: string }[] = [
  { scope: 'read', role: 'ROLE_VIEWER', title: 'Look only', text: 'See requests, connections, rules and workloads.' },
  { scope: 'decide', role: 'ROLE_APPROVER', title: 'Look and decide', text: 'Also allow, deny and dismiss waiting requests.' },
  { scope: 'write', role: 'ROLE_EDITOR', title: 'Look, decide and change rules', text: 'Also create, change and delete rules.' },
]

// Consent asks whether an application may act for the person who is logged in.
export function Consent({ me }: { me: Me }) {
  const query = location.search
  const [app, setApp] = useState<AppRequest>()
  const [scope, setScope] = useState<AppScope>('read')
  const act = useAction()
  useEffect(() => { document.title = 'Connect an app · KubeKnock'; act.run(async () => setApp(await appRequest(query))) }, [query])
  const send = (s: AppScope | '') => act.run(async () => location.assign(await answerApp(query, s)))
  if (!app) return <Door wider><h1>Connect an app</h1>{act.error ? <><Problem>{act.error}</Problem><p>Nothing was connected. Start again in the app.</p></> : <Loading />}</Door>
  // Somewhere is enough: the server checks the role for each place again.
  const own = (role: typeof levels[number]['role']) => (me.grants ?? []).some(g => can(me, role, g.cluster, g.namespace))
  const offered = levels.filter(l => app.scopes?.includes(l.scope))
  return <Door wider>
    <h1>Let {app.name} use KubeKnock?</h1>
    <p>It will act as <strong>{person(me.name)}</strong>. It can never do more than you can, and it cannot change settings, modes or access.</p>
    <Problem>{act.error}</Problem>
    <fieldset className="choices"><legend>What it may do</legend>{offered.map(l => <label key={l.scope}>
      <input type="radio" name="scope" checked={scope === l.scope} disabled={!own(l.role)} onChange={() => setScope(l.scope)} />
      <span><strong>{l.title}</strong><br /><span className="muted small">{l.text}{!own(l.role) && ' Your own role does not allow this.'}</span></span></label>)}</fieldset>
    <p className="muted small">{app.local ? <>The app runs on this computer. Continue only if you have just started the connection yourself.</> : <>Your answer goes to <strong>{app.redirect_host}</strong>. Continue only if you know this address.</>} The app chose its name itself; nobody has checked it.{app.site && <> It says that its site is {app.site}.</>}</p>
    <p className="muted small">The access ends after {app.days ? `${app.days} ${app.days === 1 ? 'day' : 'days'}` : `${app.hours} hours`}. You can end it earlier under Settings.</p>
    <div className="options two"><button type="button" className="tall" disabled={act.busy} onClick={() => send('')}>Cancel</button><button type="button" className="primary tall" disabled={act.busy} onClick={() => send(scope)}>Allow</button></div>
  </Door>
}
