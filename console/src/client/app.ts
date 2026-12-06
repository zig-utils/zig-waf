import { createWafApiClient, WafApiError } from '../api/client.ts'

export interface ConsoleBootConfig {
  apiBase: string
  consoleVersion: string
}

export function readBootConfig(root: HTMLElement): ConsoleBootConfig {
  return {
    apiBase: root.dataset.apiBase || '/api/v1',
    consoleVersion: root.dataset.consoleVersion || '0.1.0',
  }
}

export async function mountConsole(root: HTMLElement): Promise<void> {
  const config = readBootConfig(root)
  const client = createWafApiClient({ baseUrl: config.apiBase })

  const main = document.createElement('main')
  main.id = 'waf-main'
  main.style.maxWidth = '72rem'
  main.style.margin = '0 auto'
  main.style.padding = '1.5rem'

  const header = document.createElement('header')
  header.className = 'waf-panel'
  header.style.padding = '1.25rem 1.5rem'
  header.style.display = 'flex'
  header.style.justifyContent = 'space-between'
  header.style.alignItems = 'center'
  header.style.gap = '1rem'

  const headingWrap = document.createElement('div')
  const h1 = document.createElement('h1')
  h1.textContent = 'zig-waf operations console'
  h1.style.margin = '0'
  h1.style.fontSize = '1.25rem'
  const sub = document.createElement('p')
  sub.className = 'waf-muted'
  sub.style.margin = '0.25rem 0 0'
  sub.style.fontSize = '0.875rem'
  sub.textContent = `Embedded static console v${config.consoleVersion} connected to ${config.apiBase}`
  headingWrap.append(h1, sub)

  const statusBadge = document.createElement('span')
  statusBadge.className = 'waf-badge waf-badge-info'
  statusBadge.textContent = 'Checking control plane...'
  statusBadge.setAttribute('role', 'status')

  header.append(headingWrap, statusBadge)
  main.append(header)
  root.replaceChildren(main)

  try {
    await client.getHealth()
    statusBadge.className = 'waf-badge waf-badge-ok'
    statusBadge.textContent = 'Control plane healthy'
  }
  catch (err) {
    statusBadge.className = 'waf-badge waf-badge-warn'
    statusBadge.textContent =
      err instanceof WafApiError
        ? `Control plane unavailable (${err.code})`
        : 'Control plane unreachable'
  }
}

if (typeof document !== 'undefined') {
  const root = document.getElementById('waf-console-root')
  if (root) {
    void mountConsole(root)
  }
}
