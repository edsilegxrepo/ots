<template>
  <nav class="navbar navbar-expand-lg bg-primary-subtle">
    <div class="container-fluid">
      <a
        class="navbar-brand"
        href="#"
        @click.prevent="$emit('navigate', '/')"
      >
        <i
          v-if="!appIcon"
          class="fas fa-user-secret me-1"
        />
        <img
          v-else
          class="me-2 ots-brand-icon"
          :src="appIcon"
          :alt="customize.appTitle || 'OTS'"
        >
        <span v-if="!customize.disableAppTitle">{{ customize.appTitle }}</span>
      </a>

      <button
        class="navbar-toggler"
        type="button"
        aria-controls="navbarSupportedContent"
        :aria-expanded="!isNavCollapsed"
        aria-label="Toggle navigation"
        @click="isNavCollapsed = !isNavCollapsed"
      >
        <span class="navbar-toggler-icon" />
      </button>

      <div
        id="navbarSupportedContent"
        :class="['collapse', 'navbar-collapse', { show: !isNavCollapsed }]"
      >
        <ul class="navbar-nav ms-auto mb-2 mb-lg-0 me-2">
          <li class="nav-item">
            <a
              class="nav-link"
              href="#"
              @click.prevent="closeNav(); $emit('show-explanation')"
            >
              <i class="fas fa-circle-info" /> {{ $t('btn-show-explanation') }}
            </a>
          </li>
          <li class="nav-item">
            <a
              class="nav-link"
              href="#"
              @click.prevent="closeNav(); $emit('navigate', '/')"
            >
              <i class="fas fa-plus" /> {{ $t('btn-new-secret') }}
            </a>
          </li>
          <li
            v-if="authState.checked && authState.authenticated && authState.isAdmin"
            class="nav-item"
          >
            <a
              id="otsAdminNavLink"
              class="nav-link"
              href="#"
              @click.prevent="closeNav(); $emit('navigate', '/admin')"
            >
              <i class="fas fa-screwdriver-wrench" /> Admin
            </a>
          </li>
        </ul>
        <select
          v-if="availableLocales.length > 1"
          v-model="selectedLocale"
          class="form-select form-select-sm w-auto me-2"
          aria-label="Language"
          @change="changeLocale"
        >
          <option
            v-for="loc in availableLocales"
            :key="loc"
            :value="loc"
          >
            {{ loc.toUpperCase() }}
          </option>
        </select>
        <form
          v-if="!customize.disableThemeSwitcher"
          class="d-flex align-items-center btn-group"
        >
          <input
            id="theme-light"
            v-model="intTheme"
            type="radio"
            name="theme"
            class="btn-check"
            value="light"
          >
          <label
            class="btn btn-outline-secondary btn-sm"
            for="theme-light"
          >
            <i class="fas fa-sun" />
          </label>

          <input
            id="theme-auto"
            v-model="intTheme"
            type="radio"
            name="theme"
            class="btn-check"
            value="auto"
          >
          <label
            class="btn btn-outline-secondary btn-sm"
            for="theme-auto"
          >
            {{ $t('btn-theme-switcher-auto') }}
          </label>

          <input
            id="theme-dark"
            v-model="intTheme"
            type="radio"
            name="theme"
            class="btn-check"
            value="dark"
          >
          <label
            class="btn btn-outline-secondary btn-sm"
            for="theme-dark"
          >
            <i class="fas fa-moon" />
          </label>
        </form>
        <div
          v-if="authState.checked && authState.authRequired"
          class="d-flex align-items-center gap-2 ms-lg-2 mt-2 mt-lg-0"
        >
          <template v-if="authState.authenticated && authState.user">
            <span
              id="otsUserBadge"
              class="badge bg-secondary-subtle text-secondary-emphasis border border-secondary-subtle d-flex align-items-center gap-1 py-1 px-2"
            >
              <i class="fas fa-user-check" />
              <span>{{ authState.user.username }}</span>
              <span
                v-for="grp in authState.user.groups.slice(0, 2)"
                :key="grp"
                class="badge bg-primary-subtle text-primary-emphasis ms-1"
              >
                {{ grp }}
              </span>
            </span>
            <button
              v-if="authState.user?.provider ? authState.user.provider !== 'forwardauth' : (hasAuthProvider('local') || hasAuthProvider('oidc') || hasAuthProvider('ldap'))"
              id="otsLogoutBtn"
              type="button"
              class="btn btn-outline-danger btn-sm"
              @click="handleLogout"
            >
              <i class="fas fa-right-from-bracket me-1" /> Sign Out
            </button>
          </template>
          <template v-else>
            <button
              v-if="hasAuthProvider('local') || hasAuthProvider('ldap')"
              id="otsLoginBtn"
              type="button"
              class="btn btn-primary btn-sm"
              @click="handleOpenLogin"
            >
              <i class="fas fa-right-to-bracket me-1" /> Sign In
            </button>
            <a
              v-if="hasAuthProvider('oidc')"
              id="otsOIDCLoginBtn"
              class="btn btn-primary btn-sm"
              href="/api/auth/oidc/login"
              @click="closeNav"
            >
              <i class="fas fa-right-to-bracket me-1" /> Sign In SSO
            </a>
          </template>
        </div>
      </div>
    </div>
  </nav>
</template>

<script lang="ts">
import { authState, hasAuthProvider, logoutSession, openLoginModal } from '../auth'
import { defineComponent } from 'vue'

export default defineComponent({
  computed: {
    appIcon(): string | null {
      const appIcon = this.customize?.appIcon || null
      const darkIcon = this.customize?.appIconDark || appIcon
      const resolvedTheme =
				this.theme === 'auto'
				  ? typeof window.getTheme === 'function'
				    ? window.getTheme()
				    : 'light'
				  : this.theme

      return resolvedTheme === 'dark' ? darkIcon : appIcon
    },

    authState() {
      return authState
    },

    availableLocales(): string[] {
      const locales = (this.$i18n as any)?.availableLocales
      return Array.isArray(locales) ? locales : []
    },
  },

  data() {
    return {
      intTheme: '',
      isNavCollapsed: true,
      selectedLocale: ((this.$i18n as any)?.locale as string) || 'en',
    }
  },

  emits: ['navigate', 'update:theme', 'show-explanation'],

  methods: {
    changeLocale(): void {
      if (this.$i18n) {
        (this.$i18n as any).locale = this.selectedLocale
      }
      document.cookie = `lang=${encodeURIComponent(this.selectedLocale)}; path=/; max-age=31536000; SameSite=Lax`
    },

    closeNav(): void {
      this.isNavCollapsed = true
    },

    async handleLogout(): Promise<void> {
      this.closeNav()
      await logoutSession()
      this.$emit('navigate', '/')
    },

    handleOpenLogin(): void {
      this.closeNav()
      openLoginModal()
    },

    hasAuthProvider(provider: string): boolean {
      return hasAuthProvider(provider)
    },
  },

  mounted(): void {
    this.intTheme = this.theme
  },

  name: 'AppNavbar',

  props: {
    customize: {
      default: () => window.OTSCustomize || {},
      required: false,
      type: Object,
    },

    theme: {
      required: true,
      type: String,
    },
  },

  watch: {
    intTheme(to: string, from: string): void {
      if (to === from) {
        return
      }

      this.$emit('update:theme', to)
    },

    theme(to: string, from: string): void {
      if (to === from) {
        return
      }

      this.intTheme = to
    },
  },
})
</script>
