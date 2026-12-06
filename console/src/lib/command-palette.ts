import type { Role } from './auth.ts'
import { roleAtLeast } from './auth.ts'
import { CONSOLE_NAV_ITEMS } from './navigation.ts'

export interface CommandEntry {
  id: string
  title: string
  category: 'Navigation' | 'Action' | 'Security'
  keywords: string[]
  shortcut?: string
  minRole: Role
  actionId: string
}

const BUILTIN_ACTION_COMMANDS: readonly CommandEntry[] = [
  {
    id: 'action.toggle-theme',
    title: 'Toggle light and dark theme',
    category: 'Action',
    keywords: ['theme', 'dark', 'light', 'appearance', 'contrast'],
    shortcut: 't',
    minRole: 'viewer',
    actionId: 'toggle-theme',
  },
  {
    id: 'action.open-bootstrap',
    title: 'Open onboarding bootstrap wizard',
    category: 'Action',
    keywords: ['setup', 'onboarding', 'bootstrap', 'wizard', 'enroll'],
    minRole: 'admin',
    actionId: 'open-bootstrap',
  },
  {
    id: 'action.create-exclusion',
    title: 'New scoped exclusion from event',
    category: 'Security',
    keywords: ['false positive', 'exclusion', 'suppress', 'ctl', 'rule'],
    minRole: 'operator',
    actionId: 'navigate:/exclusions',
  },
  {
    id: 'action.sign-out',
    title: 'Sign out of current session',
    category: 'Security',
    keywords: ['logout', 'signout', 'session', 'auth'],
    minRole: 'viewer',
    actionId: 'sign-out',
  },
]

export function buildCommandList(role: Role | null | undefined, extra: CommandEntry[] = []): CommandEntry[] {
  const navCommands: CommandEntry[] = CONSOLE_NAV_ITEMS.map((item) => ({
    id: `nav.${item.id}`,
    title: `Go to ${item.label}`,
    category: 'Navigation',
    keywords: [item.id, item.label.toLowerCase(), ...item.description.toLowerCase().split(/\s+/)],
    shortcut: item.shortcut,
    minRole: item.minRole,
    actionId: `navigate:${item.path}`,
  }))

  return [...navCommands, ...BUILTIN_ACTION_COMMANDS, ...extra].filter((cmd) =>
    roleAtLeast(role, cmd.minRole),
  )
}

const MAX_QUERY_LEN = 128

function scoreMatch(query: string, candidate: string): number {
  if (!query) return 1
  const q = query.toLowerCase()
  const c = candidate.toLowerCase()
  if (c === q) return 100
  if (c.startsWith(q)) return 80
  if (c.includes(q)) return 60
  // Bounded subsequence match
  let qi = 0
  for (let ci = 0; ci < c.length && qi < q.length; ci += 1) {
    if (c[ci] === q[qi]) qi += 1
  }
  return qi === q.length ? 30 : 0
}

export function filterCommands(commands: CommandEntry[], rawQuery: string): CommandEntry[] {
  const query = rawQuery.trim().slice(0, MAX_QUERY_LEN)
  if (!query) return commands

  const scored: Array<{ cmd: CommandEntry; score: number }> = []
  for (const cmd of commands) {
    let best = scoreMatch(query, cmd.title)
    best = Math.max(best, scoreMatch(query, cmd.category))
    for (const kw of cmd.keywords) {
      best = Math.max(best, scoreMatch(query, kw))
    }
    if (best > 0) {
      scored.push({ cmd, score: best })
    }
  }
  scored.sort((a, b) => b.score - a.score || a.cmd.title.localeCompare(b.cmd.title))
  return scored.map((entry) => entry.cmd)
}
