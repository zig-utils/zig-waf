import type { Role } from './auth.ts'
import { roleAtLeast } from './auth.ts'

export type ConsoleRouteId =
  | 'overview'
  | 'events'
  | 'rulesets'
  | 'exclusions'
  | 'fleet'
  | 'settings'

export interface NavItem {
  id: ConsoleRouteId
  label: string
  path: string
  shortcut: string
  minRole: Role
  description: string
}

export const CONSOLE_NAV_ITEMS: readonly NavItem[] = [
  {
    id: 'overview',
    label: 'Overview',
    path: '/',
    shortcut: 'g o',
    minRole: 'viewer',
    description: 'Fleet health, enforcement mode, and recent alerts',
  },
  {
    id: 'events',
    label: 'Live events',
    path: '/events',
    shortcut: 'g e',
    minRole: 'viewer',
    description: 'Real-time WAF detections, matched rules, and transaction detail',
  },
  {
    id: 'rulesets',
    label: 'Rulesets',
    path: '/rulesets',
    shortcut: 'g r',
    minRole: 'viewer',
    description: 'SecLang authoring, version diffs, signed bundles, canaries, and rollback',
  },
  {
    id: 'exclusions',
    label: 'Exclusions',
    path: '/exclusions',
    shortcut: 'g x',
    minRole: 'operator',
    description: 'Event-driven scoped exclusion wizard with blast radius and replay checks',
  },
  {
    id: 'fleet',
    label: 'Fleet',
    path: '/fleet',
    shortcut: 'g f',
    minRole: 'viewer',
    description: 'Enrolled WAF nodes, heartbeats, certificates, and rollout drift',
  },
  {
    id: 'settings',
    label: 'Settings',
    path: '/settings',
    shortcut: 'g s',
    minRole: 'admin',
    description: 'Identity providers, API tokens, retention, and alert channels',
  },
] as const

export function getVisibleNavItems(role: Role | null | undefined): NavItem[] {
  return CONSOLE_NAV_ITEMS.filter((item) => roleAtLeast(role, item.minRole))
}

export function matchRouteFromPath(pathname: string): ConsoleRouteId {
  const clean = pathname.split(/[?#]/)[0] || '/'
  for (const item of CONSOLE_NAV_ITEMS) {
    if (item.path === '/' && clean === '/') return item.id
    if (item.path !== '/' && (clean === item.path || clean.startsWith(`${item.path}/`))) {
      return item.id
    }
  }
  return 'overview'
}
