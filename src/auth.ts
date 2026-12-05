import { reactive } from 'vue'

export interface AuthUser {
  canSendEmail?: boolean
  email?: string
  groups: string[]
  isAdmin?: boolean
  provider: string
  username: string
}

export const authState = reactive({
  authProvider: '',
  authProviders: [] as string[],
  authRequired: false,
  authenticated: false,
  canSendEmail: true,
  checked: false,
  isAdmin: false,
  receiptsEnabled: false,
  showLoginModal: false,
  smtpAllowUnauthenticated: false,
  smtpNotificationsEnabled: false,
  user: null as AuthUser | null,
})

export function hasAuthProvider(provider: string): boolean {
  if (!provider) {
    return false
  }
  return authState.authProviders.includes(provider) || authState.authProvider === provider
}

export function closeLoginModal(): void {
  authState.showLoginModal = false
}

let pendingInit: Promise<void> | null = null

export function initAuthSession(): Promise<void> {
  if (authState.checked) {
    return Promise.resolve()
  }
  if (pendingInit) {
    return pendingInit
  }
  pendingInit = runInitAuthSession().finally(() => {
    pendingInit = null
  })
  return pendingInit
}

async function runInitAuthSession(): Promise<void> {
  if (typeof fetch !== 'function') {
    authState.checked = true
    return
  }

  try {
    const resp = await fetch('/api/settings', { credentials: 'same-origin' })
    if (resp.ok && typeof resp.json === 'function') {
      const settings = await resp
        .json()
        .catch(() => ({}))
      const parsedProviders = Array.isArray(settings.authProviders)
        ? settings.authProviders.filter((p: unknown): p is string => typeof p === 'string' && p.length > 0)
        : []
      authState.authProvider = settings.authProvider || ''
      authState.authProviders = parsedProviders.length > 0
        ? parsedProviders
        : authState.authProvider && authState.authProvider !== 'multi'
          ? [authState.authProvider]
          : []
      authState.authRequired = Boolean(settings.authRequired)
      authState.receiptsEnabled = Boolean(settings.receiptsEnabled)
      authState.smtpAllowUnauthenticated = Boolean(settings.smtpAllowUnauthenticated)
      authState.smtpNotificationsEnabled = Boolean(settings.smtpNotificationsEnabled)
      authState.canSendEmail = Boolean(settings.smtpAllowUnauthenticated || !settings.authRequired)
    }
  } catch {
    authState.checked = true
    return
  }

  if (authState.authRequired) {
    await refreshAuthMe()
  } else {
    authState.authenticated = false
    authState.isAdmin = false
    authState.user = null
  }
  authState.checked = true
}

export async function loginWithPassword(
  username: string,
  password: string,
): Promise<{ error?: string; ok: boolean }> {
  try {
    const resp = await fetch('/api/auth/login', {
      body: JSON.stringify({ password, username }),
      credentials: 'same-origin',
      headers: { 'content-type': 'application/json' },
      method: 'POST',
    })
    const data = await resp
      .json()
      .catch(() => ({}))
    if (resp.ok && data?.user) {
      authState.authenticated = true
      authState.isAdmin = Boolean(data.user.isAdmin)
      authState.canSendEmail = data.user.canSendEmail === undefined ? true : Boolean(data.user.canSendEmail)
      authState.showLoginModal = false
      authState.user = {
        canSendEmail: authState.canSendEmail,
        email: data.user.email || '',
        groups: Array.isArray(data.user.groups) ? data.user.groups : [],
        isAdmin: Boolean(data.user.isAdmin),
        provider: data.user.provider || 'local',
        username: data.user.username || username,
      }
      return { ok: true }
    }
    return { error: data?.error || 'Invalid username or password', ok: false }
  } catch {
    return { error: 'Network error while authenticating', ok: false }
  }
}

export async function logoutSession(): Promise<void> {
  try {
    if (typeof fetch === 'function') {
      await fetch('/api/auth/logout', {
        credentials: 'same-origin',
        method: 'POST',
      })
    }
  } catch {
    // Clear local session state even if network call fails
  } finally {
    authState.authenticated = false
    authState.canSendEmail = Boolean(authState.smtpAllowUnauthenticated || !authState.authRequired)
    authState.isAdmin = false
    authState.user = null
  }
}

export function openLoginModal(): void {
  authState.showLoginModal = true
}

export async function refreshAuthMe(): Promise<boolean> {
  if (typeof fetch !== 'function') {
    return false
  }
  try {
    const resp = await fetch('/api/auth/me', { credentials: 'same-origin' })
    if (!resp.ok) {
      authState.authenticated = false
      authState.canSendEmail = Boolean(authState.smtpAllowUnauthenticated || !authState.authRequired)
      authState.isAdmin = false
      authState.user = null
      return false
    }
    const data = await resp.json()
    if (data?.authenticated && data?.username) {
      authState.authenticated = true
      authState.isAdmin = Boolean(data.isAdmin)
      authState.canSendEmail = data.canSendEmail === undefined ? true : Boolean(data.canSendEmail)
      authState.user = {
        canSendEmail: authState.canSendEmail,
        email: data.email || '',
        groups: Array.isArray(data.groups) ? data.groups : [],
        isAdmin: Boolean(data.isAdmin),
        provider: data.provider || (authState.authProvider && authState.authProvider !== 'multi' ? authState.authProvider : authState.authProviders[0]) || 'local',
        username: data.username,
      }
      return true
    }
  } catch {
    // Ignore transient probe errors
  }
  authState.authenticated = false
  authState.canSendEmail = Boolean(authState.smtpAllowUnauthenticated || !authState.authRequired)
  authState.isAdmin = false
  authState.user = null
  return false
}

export function resetAuthState(): void {
  pendingInit = null
  authState.authProvider = ''
  authState.authProviders = []
  authState.authRequired = false
  authState.authenticated = false
  authState.canSendEmail = true
  authState.checked = false
  authState.isAdmin = false
  authState.receiptsEnabled = false
  authState.showLoginModal = false
  authState.smtpAllowUnauthenticated = false
  authState.smtpNotificationsEnabled = false
  authState.user = null
}
