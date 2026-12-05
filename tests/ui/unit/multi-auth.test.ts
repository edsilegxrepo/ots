import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import {
  authState,
  hasAuthProvider,
  initAuthSession,
  resetAuthState,
} from '../../../src/auth'
import AppAdmin from '../../../src/components/admin.vue'
import AppCreate from '../../../src/components/create.vue'
import AppNavbar from '../../../src/components/navbar.vue'

describe('Phase B multi-auth UI discovery and overlays', () => {
  beforeAll(async () => {
    if (!window.crypto?.subtle) {
      const nodeCrypto = await import('node:crypto')
      Object.defineProperty(window, 'crypto', {
        configurable: true,
        value: nodeCrypto.webcrypto,
      })
    }
  })

  beforeEach(() => {
    resetAuthState()
    vi.restoreAllMocks()
  })

  it('populates authProviders and falls back to authProvider when absent', async () => {
    const fetchMock = vi.fn().mockResolvedValueOnce({
      json: async () => ({
        authProvider: 'multi',
        authProviders: ['local', 'oidc'],
        authRequired: true,
      }),
      ok: true,
    }).mockResolvedValueOnce({
      ok: false,
      status: 401,
    })
    vi.stubGlobal('fetch', fetchMock)

    await initAuthSession()
    expect(authState.authProvider).toBe('multi')
    expect(authState.authProviders).toEqual(['local', 'oidc'])
    expect(hasAuthProvider('local')).toBe(true)
    expect(hasAuthProvider('oidc')).toBe(true)
    expect(hasAuthProvider('forwardauth')).toBe(false)
    expect(hasAuthProvider('')).toBe(false)

    resetAuthState()
    fetchMock.mockReset()
    fetchMock.mockResolvedValueOnce({
      json: async () => ({
        authProvider: 'forwardauth',
        authProviders: [],
        authRequired: true,
      }),
      ok: true,
    }).mockResolvedValueOnce({
      ok: false,
      status: 401,
    })

    await initAuthSession()
    expect(authState.authProviders).toEqual(['forwardauth'])
    expect(hasAuthProvider('forwardauth')).toBe(true)
    expect(hasAuthProvider('local')).toBe(false)
    expect(hasAuthProvider('')).toBe(false)
  })

  it('renders concurrent Local and OIDC overlays/buttons and gates Sign Out for forwardauth users', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      json: async () => ({
        authProvider: 'multi',
        authProviders: ['local', 'forwardauth', 'oidc'],
        authRequired: true,
      }),
      ok: true,
      status: 401,
    }))

    authState.checked = true
    authState.authRequired = true
    authState.authProvider = 'multi'
    authState.authProviders = ['local', 'forwardauth', 'oidc']
    authState.authenticated = false

    const navWrapper = mount(AppNavbar, {
      global: {
        mocks: {
          $i18n: { availableLocales: ['en'], locale: 'en' },
          $t: (key: string) => key,
        },
      },
      props: {
        customize: {},
        theme: 'light',
      },
    })
    expect(navWrapper.find('#otsLoginBtn').exists()).toBe(true)
    expect(navWrapper.find('#otsOIDCLoginBtn').exists()).toBe(true)
    expect(navWrapper.find('#otsLogoutBtn').exists()).toBe(false)

    // Native LDAP + OIDC concurrent discovery renders Sign In + Sign In SSO together.
    authState.authProviders = ['ldap', 'oidc']
    await flushPromises()
    expect(hasAuthProvider('ldap')).toBe(true)
    expect(navWrapper.find('#otsLoginBtn').exists()).toBe(true)
    expect(navWrapper.find('#otsOIDCLoginBtn').exists()).toBe(true)
    authState.authProviders = ['local', 'forwardauth', 'oidc']
    await flushPromises()

    // ForwardAuth user in multi-auth mode must NOT show Sign Out; OIDC user MUST show Sign Out.
    authState.authenticated = true
    authState.user = { groups: ['OTS-Creators'], provider: 'forwardauth', username: 'user4' }
    await flushPromises()
    expect(navWrapper.find('#otsLogoutBtn').exists()).toBe(false)

    authState.user = { groups: ['OTS-Creators'], provider: 'oidc', username: 'user3' }
    await flushPromises()
    expect(navWrapper.find('#otsLogoutBtn').exists()).toBe(true)

    // Unauthenticated Create mounts both #otsAuthLockCard and #otsAuthOIDCCard concurrently (including LDAP+OIDC).
    authState.authenticated = false
    authState.user = null
    authState.authProviders = ['ldap', 'oidc']
    const createWrapper = mount(AppCreate, {
      global: {
        mocks: {
          $t: (key: string) => key,
        },
        stubs: {
          'app-display-url': true,
          'app-message-modal-button': true,
        },
      },
      props: {
        customize: { maxSecretSize: 1048576 },
      },
    })
    await flushPromises()
    expect(createWrapper.find('#otsAuthLockCard').exists()).toBe(true)
    expect(createWrapper.find('#otsAuthOIDCCard').exists()).toBe(true)
    expect(createWrapper.find('#otsAuthForwardCard').exists()).toBe(false)

    // ForwardAuth-only mode with 401 renders #otsAuthForwardCard.
    authState.authProvider = 'forwardauth'
    authState.authProviders = ['forwardauth']
    await createWrapper.setData({ writeDeniedStatus: 401 })
    await flushPromises()
    expect(createWrapper.find('#otsAuthForwardCard').exists()).toBe(true)
    expect(createWrapper.find('#otsAuthLockCard').exists()).toBe(false)
    expect(createWrapper.find('#otsAuthOIDCCard').exists()).toBe(false)

    // OIDC 401 expiry during multi-auth secret submit emits SSO expiry instead of opening Local Login modal.
    createWrapper.unmount()
    authState.checked = true
    authState.authProvider = 'multi'
    authState.authProviders = ['local', 'oidc']
    authState.authenticated = true
    authState.showLoginModal = false
    authState.user = { groups: ['OTS-Creators'], provider: 'oidc', username: 'user3' }
    vi.stubGlobal('fetch', vi.fn().mockImplementation((url: string) => {
      if (url.startsWith('/api/create/raw')) {
        return Promise.resolve({ ok: false, status: 401 })
      }
      return Promise.resolve({ ok: true, status: 204 })
    }))
    const oidcMultiWrapper = mount(AppCreate, {
      global: {
        mocks: {
          $t: (key: string) => key,
        },
        stubs: {
          FilesDisplay: true,
          GrowArea: {
            emits: ['update:modelValue'],
            props: ['modelValue'],
            template: '<textarea :value="modelValue" @input="$emit(\'update:modelValue\', $event.target.value)" />',
          },
          'app-display-url': true,
          'app-message-modal-button': true,
        },
      },
      props: {
        customize: { maxSecretSize: 1048576 },
      },
    })
    await flushPromises()
    expect(oidcMultiWrapper.find('#createSecretData').exists()).toBe(true)
    ;(oidcMultiWrapper.vm.$data as { secret: string }).secret = 'sso-secret'
    await oidcMultiWrapper.find('form').trigger('submit.prevent')
    await vi.waitFor(() => {
      expect(oidcMultiWrapper.emitted('error')?.[0]?.[0]).toContain('SSO session expired')
    }, { timeout: 5000 })
    expect(authState.showLoginModal).toBe(false)
    oidcMultiWrapper.unmount()

    // Admin Users view exposes 'ldap' option alongside 'local', 'forwardauth', 'oidc'.
    resetAuthState()
    authState.checked = true
    authState.authenticated = true
    authState.isAdmin = true
    vi.stubGlobal('fetch', vi.fn().mockImplementation((url: string, init?: RequestInit) => {
      if (url === '/api/admin/users' && init?.method === 'POST') {
        return Promise.resolve({ json: async () => ({ success: true }), ok: true, status: 200 })
      }
      if (url === '/api/admin/users') {
        return Promise.resolve({ json: async () => ({ users: [] }), ok: true, status: 200 })
      }
      return Promise.resolve({ json: async () => ({}), ok: true, status: 200 })
    }))
    const adminWrapper = mount(AppAdmin)
    await flushPromises()
    await adminWrapper.find('#otsAdminTab-users').trigger('click')
    await flushPromises()
    const pwInput = adminWrapper.find('input[type="password"]')
    await pwInput.setValue('ShouldBeCleared!')
    const providerOpts = adminWrapper.findAll('select option').map(o => o.attributes('value'))
    expect(providerOpts).toContain('ldap')
    await adminWrapper.find('select').setValue('ldap')
    await flushPromises()
    expect((pwInput.element as HTMLInputElement).disabled).toBe(true)
    expect((pwInput.element as HTMLInputElement).value).toBe('')
    await adminWrapper.find('input[placeholder="Username"]').setValue('user2')
    await adminWrapper.find('form').trigger('submit.prevent')
    await flushPromises()
    const calls = (fetch as unknown as ReturnType<typeof vi.fn>).mock.calls
    const postCall = calls.find(([u, opt]) => u === '/api/admin/users' && opt?.method === 'POST')
    expect(postCall).toBeTruthy()
    const sentBody = JSON.parse(postCall?.[1].body as string)
    expect(sentBody.provider).toBe('ldap')
    expect(sentBody.password).toBe('')
    adminWrapper.unmount()
  })
})
