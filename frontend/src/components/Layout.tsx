import { NavLink, Outlet } from 'react-router-dom'
import { useAuth } from '../lib/auth'

const NAV = [
  { to: '/', label: 'Dashboard', end: true },
  { to: '/alerts', label: 'Alerts' },
  { to: '/events', label: 'Events' },
  { to: '/sessions', label: 'Honeypot sessions' },
  { to: '/ips', label: 'IP addresses' },
  { to: '/rules', label: 'Detection rules' },
  { to: '/upload', label: 'Upload logs' },
]

export function Logo() {
  return (
    <span className="logo">
      <svg viewBox="0 0 32 32" width="26" height="26" aria-hidden>
        <rect width="32" height="32" fill="#6d28d9" />
        <path d="M7 21l5-10 4 7 3-4 6 7" fill="none" stroke="#fff" strokeWidth="2.5"
              strokeLinecap="square" strokeLinejoin="miter" />
      </svg>
      LogHound
    </span>
  )
}

export default function Layout() {
  const { user, logout } = useAuth()
  return (
    <div className="shell">
      <aside className="sidebar">
        <Logo />
        <nav>
          {NAV.map((n) => (
            <NavLink key={n.to} to={n.to} end={n.end}>{n.label}</NavLink>
          ))}
          {user?.role === 'admin' && <NavLink to="/audit">Audit log</NavLink>}
        </nav>
        <div className="sidebar-foot">
          <div>
            <div className="user-name">{user?.username}</div>
            <div className="muted small">{user?.role}</div>
          </div>
          <button className="btn btn-ghost" onClick={logout}>Sign out</button>
        </div>
      </aside>
      <main className="content">
        <Outlet />
      </main>
    </div>
  )
}
