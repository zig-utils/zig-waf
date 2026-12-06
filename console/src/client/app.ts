import { createWafApiClient } from '../api/client.ts'
import type { AuthState } from '../lib/auth.ts'
import {
  createInitialAuthState,
  isSessionExpiringSoon,
  loginWithLocalCredentials,
  markSessionExpired,
} from '../lib/auth.ts'
import {
  advanceBootstrapWizard,
  createBootstrapState,
  retreatBootstrapWizard,
} from '../lib/bootstrap.ts'
import { buildCommandList, filterCommands } from '../lib/command-palette.ts'
import { normalizeBoundaryError } from '../lib/error-boundary.ts'
import type { ConsoleRouteId } from '../lib/navigation.ts'
import { getVisibleNavItems, matchRouteFromPath } from '../lib/navigation.ts'
import type { WafTheme } from '../lib/theme.ts'
import { THEME_STORAGE_KEY, toggleTheme } from '../lib/theme.ts'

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
  let theme: WafTheme = (localStorage.getItem(THEME_STORAGE_KEY) === 'light' ? 'light' : 'dark')
  let activeRoute: ConsoleRouteId = matchRouteFromPath(window.location.pathname)
  let authState: AuthState = createInitialAuthState(window.location.pathname)
  let bootstrapState = createBootstrapState()
  let showBootstrap = false
  let paletteOpen = false
  let paletteQuery = ''
  let boundaryError: ReturnType<typeof normalizeBoundaryError> | null = null

  const applyTheme = () => {
    document.documentElement.dataset.wafTheme = theme
    localStorage.setItem(THEME_STORAGE_KEY, theme)
  }
  applyTheme()

  const client = createWafApiClient({
    baseUrl: config.apiBase,
    onUnauthorized: (err) => {
      authState = markSessionExpired(authState, window.location.pathname, err.message)
      render()
    },
  })

  const navigateTo = (path: string) => {
    activeRoute = matchRouteFromPath(path)
    window.history.pushState({}, '', path)
    showBootstrap = false
    paletteOpen = false
    boundaryError = null
    render()
  }

  const executeCommand = async (actionId: string) => {
    paletteOpen = false
    if (actionId === 'toggle-theme') {
      theme = toggleTheme(theme)
      applyTheme()
      render()
      return
    }
    if (actionId === 'open-bootstrap') {
      showBootstrap = true
      render()
      return
    }
    if (actionId === 'sign-out') {
      try {
        await client.endSession()
      }
      catch {
        // Proceed to local unauthenticated view even if session already expired.
      }
      authState = {
        phase: 'unauthenticated',
        identity: null,
        expiresAt: null,
        returnTo: '/',
        errorMessage: null,
      }
      render()
      return
    }
    if (actionId.startsWith('navigate:')) {
      navigateTo(actionId.slice('navigate:'.length))
    }
  }

  const renderLogin = (): HTMLElement => {
    const wrap = document.createElement('section')
    wrap.className = 'waf-auth-wrap'
    const card = document.createElement('div')
    card.className = 'waf-panel waf-auth-card'

    const h1 = document.createElement('h1')
    h1.className = 'waf-card-title'
    h1.textContent = authState.phase === 'expired' ? 'Session expired' : 'Sign in to zig-waf'
    const sub = document.createElement('p')
    sub.className = 'waf-muted waf-card-subtitle'
    sub.textContent = 'Authenticate with local credentials or your organization OIDC provider.'
    card.append(h1, sub)

    if (authState.errorMessage) {
      const alert = document.createElement('div')
      alert.className = 'waf-banner waf-banner-danger'
      alert.setAttribute('role', 'alert')
      alert.textContent = authState.errorMessage
      card.append(alert)
    }

    const form = document.createElement('form')
    form.className = 'waf-form'

    const emailInput = document.createElement('input')
    emailInput.type = 'email'
    emailInput.className = 'waf-input'
    emailInput.placeholder = 'admin@example.com'
    emailInput.autocomplete = 'username'
    emailInput.required = true

    const passwordInput = document.createElement('input')
    passwordInput.type = 'password'
    passwordInput.className = 'waf-input'
    passwordInput.placeholder = 'Password'
    passwordInput.autocomplete = 'current-password'
    passwordInput.required = true

    const submit = document.createElement('button')
    submit.type = 'submit'
    submit.className = 'waf-btn waf-btn-primary'
    submit.textContent = 'Sign in'

    form.append(emailInput, passwordInput, submit)
    form.addEventListener('submit', async (e) => {
      e.preventDefault()
      submit.disabled = true
      const result = await loginWithLocalCredentials(
        client,
        emailInput.value,
        passwordInput.value,
        authState.returnTo,
      )
      authState = result.state
      render()
    })

    card.append(form)
    wrap.append(card)
    return wrap
  }

  const renderPalette = (): HTMLElement => {
    const backdrop = document.createElement('div')
    backdrop.className = 'waf-modal-backdrop'
    const dialog = document.createElement('div')
    dialog.className = 'waf-panel waf-palette'
    dialog.setAttribute('role', 'dialog')
    dialog.setAttribute('aria-modal', 'true')
    dialog.setAttribute('aria-label', 'Command palette')

    const input = document.createElement('input')
    input.type = 'search'
    input.className = 'waf-input'
    input.placeholder = 'Jump to view or run an action...'
    input.value = paletteQuery

    const list = document.createElement('ul')
    list.className = 'waf-palette-list'
    list.setAttribute('role', 'listbox')

    const allCommands = buildCommandList(authState.identity?.role)
    const renderItems = () => {
      list.replaceChildren()
      const matches = filterCommands(allCommands, paletteQuery)
      for (const cmd of matches) {
        const li = document.createElement('li')
        li.className = 'waf-palette-item'
        li.setAttribute('role', 'option')
        const title = document.createElement('span')
        title.textContent = cmd.title
        const badge = document.createElement('span')
        badge.className = 'waf-badge waf-badge-neutral'
        badge.textContent = cmd.category
        li.append(title, badge)
        li.addEventListener('click', () => void executeCommand(cmd.actionId))
        list.append(li)
      }
    }
    renderItems()

    input.addEventListener('input', () => {
      paletteQuery = input.value
      renderItems()
    })
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        paletteOpen = false
        render()
      }
    })
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) {
        paletteOpen = false
        render()
      }
    })

    dialog.append(input, list)
    backdrop.append(dialog)
    queueMicrotask(() => input.focus())
    return backdrop
  }

  const render = () => {
    try {
      if (authState.phase === 'unauthenticated' || authState.phase === 'expired') {
        root.replaceChildren(renderLogin())
        return
      }

      const shell = document.createElement('div')
      shell.className = 'waf-shell'

      const sidebar = document.createElement('aside')
      sidebar.className = 'waf-sidebar'
      sidebar.setAttribute('aria-label', 'Console navigation')

      const brand = document.createElement('div')
      brand.className = 'waf-brand'
      const mark = document.createElement('span')
      mark.className = 'waf-brand-mark'
      mark.textContent = 'ZW'
      const brandText = document.createElement('div')
      const strong = document.createElement('strong')
      strong.className = 'waf-brand-title'
      strong.textContent = 'zig-waf'
      const sub = document.createElement('div')
      sub.className = 'waf-muted waf-brand-sub'
      sub.textContent = `Console v${config.consoleVersion}`
      brandText.append(strong, sub)
      brand.append(mark, brandText)

      const nav = document.createElement('nav')
      nav.className = 'waf-nav'
      for (const item of getVisibleNavItems(authState.identity?.role ?? 'viewer')) {
        const a = document.createElement('a')
        a.className = `waf-nav-link ${activeRoute === item.id ? 'waf-nav-link-active' : ''}`
        a.href = item.path
        const label = document.createElement('span')
        label.textContent = item.label
        const kbd = document.createElement('kbd')
        kbd.className = 'waf-kbd'
        kbd.textContent = item.shortcut
        a.append(label, kbd)
        a.addEventListener('click', (e) => {
          e.preventDefault()
          navigateTo(item.path)
        })
        nav.append(a)
      }
      sidebar.append(brand, nav)

      const mainWrap = document.createElement('div')
      mainWrap.className = 'waf-shell-main'

      const topbar = document.createElement('header')
      topbar.className = 'waf-topbar'
      const title = document.createElement('h1')
      title.className = 'waf-topbar-title'
      title.textContent = showBootstrap ? 'Bootstrap onboarding' : activeRoute

      const actions = document.createElement('div')
      actions.className = 'waf-topbar-actions'

      const cmdBtn = document.createElement('button')
      cmdBtn.type = 'button'
      cmdBtn.className = 'waf-btn waf-btn-secondary'
      cmdBtn.textContent = 'Commands (Cmd+K)'
      cmdBtn.addEventListener('click', () => {
        paletteOpen = true
        paletteQuery = ''
        render()
      })

      const themeBtn = document.createElement('button')
      themeBtn.type = 'button'
      themeBtn.className = 'waf-btn waf-btn-secondary'
      themeBtn.textContent = theme === 'dark' ? 'Light theme' : 'Dark theme'
      themeBtn.addEventListener('click', () => void executeCommand('toggle-theme'))

      const idBadge = document.createElement('span')
      idBadge.className = 'waf-badge waf-badge-info'
      idBadge.textContent = authState.identity
        ? `${authState.identity.email} (${authState.identity.role})`
        : 'Checking session...'

      actions.append(cmdBtn, themeBtn, idBadge)
      topbar.append(title, actions)
      mainWrap.append(topbar)

      if (isSessionExpiringSoon(authState.expiresAt)) {
        const warn = document.createElement('div')
        warn.className = 'waf-banner waf-banner-warn'
        warn.setAttribute('role', 'status')
        warn.textContent = 'Your session will expire soon. Save pending edits or sign in again.'
        mainWrap.append(warn)
      }

      const main = document.createElement('main')
      main.id = 'waf-main'
      main.className = 'waf-content'

      if (boundaryError) {
        const box = document.createElement('section')
        box.className = 'waf-panel waf-error-boundary'
        box.setAttribute('role', 'alert')
        const h2 = document.createElement('h2')
        h2.className = 'waf-card-title'
        h2.textContent = `${boundaryError.title} (${boundaryError.code})`
        const p = document.createElement('p')
        p.className = 'waf-muted'
        p.textContent = boundaryError.message
        box.append(h2, p)
        main.append(box)
      }
      else if (showBootstrap) {
        const card = document.createElement('section')
        card.className = 'waf-panel waf-card'
        const ol = document.createElement('ol')
        ol.className = 'waf-stepper'
        for (const step of bootstrapState.steps) {
          const li = document.createElement('li')
          li.className = `waf-step ${step.completed ? 'waf-step-done' : ''}`
          const st = document.createElement('strong')
          st.textContent = step.title
          const desc = document.createElement('p')
          desc.className = 'waf-muted'
          desc.textContent = step.description
          li.append(st, desc)
          ol.append(li)
        }
        const navBtns = document.createElement('div')
        navBtns.className = 'waf-topbar-actions'
        const back = document.createElement('button')
        back.type = 'button'
        back.className = 'waf-btn waf-btn-secondary'
        back.textContent = 'Back'
        back.addEventListener('click', () => {
          bootstrapState = retreatBootstrapWizard(bootstrapState)
          render()
        })
        const next = document.createElement('button')
        next.type = 'button'
        next.className = 'waf-btn waf-btn-primary'
        next.textContent = 'Continue'
        next.addEventListener('click', () => {
          const res = advanceBootstrapWizard(bootstrapState)
          bootstrapState = res.next
          if (res.finished) showBootstrap = false
          render()
        })
        navBtns.append(back, next)
        card.append(ol, navBtns)
        main.append(card)
      }
      else {
        const panel = document.createElement('section')
        panel.className = 'waf-panel waf-card'
        const h2 = document.createElement('h2')
        h2.className = 'waf-card-title'
        h2.textContent = `Workspace: ${activeRoute}`
        const p = document.createElement('p')
        p.className = 'waf-muted waf-card-subtitle'
        p.textContent = `Connected to ${config.apiBase}. Press Cmd+K or Ctrl+K to open the command palette.`
        panel.append(h2, p)
        main.append(panel)
      }

      mainWrap.append(main)
      shell.append(sidebar, mainWrap)
      if (paletteOpen) {
        root.replaceChildren(shell, renderPalette())
      }
      else {
        root.replaceChildren(shell)
      }
    }
    catch (err) {
      boundaryError = normalizeBoundaryError(err)
      const fallback = document.createElement('section')
      fallback.className = 'waf-panel waf-error-boundary'
      fallback.setAttribute('role', 'alert')
      fallback.textContent = `${boundaryError.title}: ${boundaryError.message}`
      root.replaceChildren(fallback)
    }
  }

  window.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault()
      paletteOpen = !paletteOpen
      paletteQuery = ''
      render()
    }
  })

  render()

  try {
    const identity = await client.getCurrentIdentity()
    authState = {
      phase: 'authenticated',
      identity,
      expiresAt: null,
      returnTo: authState.returnTo,
      errorMessage: null,
    }
  }
  catch (err) {
    const normalized = normalizeBoundaryError(err)
    if (normalized.requiresReauth) {
      authState = {
        phase: 'unauthenticated',
        identity: null,
        expiresAt: null,
        returnTo: authState.returnTo,
        errorMessage: null,
      }
    }
    else {
      boundaryError = normalized
    }
  }
  render()
}

if (typeof document !== 'undefined') {
  const root = document.getElementById('waf-console-root')
  if (root) {
    void mountConsole(root)
  }
}
