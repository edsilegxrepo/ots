<template>
  <div id="app">
    <app-navbar
      v-model:theme="theme"
      :customize="customize"
      @navigate="navigate"
      @show-explanation="showExplanationModal = true"
    />

    <div class="container ots-vault-container mt-4">
      <div
        v-if="error"
        class="row justify-content-center"
      >
        <div class="col-12 col-md-8">
          <div
            class="alert alert-danger"
            role="alert"
          >
            {{ safeError }}
          </div>
        </div>
      </div>

      <div class="row">
        <div class="col">
          <router-view
            @error="displayError"
            @navigate="navigate"
          />
        </div>
      </div>

      <div
        class="row mt-4"
      >
        <div class="col form-text text-center">
          <span
            v-if="!customize.disablePoweredBy"
            class="mx-2"
          >
            {{ $t('text-powered-by') }}
            <a
              href="https://github.com/edsilegxrepo/ots"
              target="_blank"
              rel="noopener noreferrer"
            ><i class="fab fa-github" /> OTS</a>
            {{ version }}
          </span>
          <span
            v-for="link in safeFooterLinks"
            :key="link.url"
            class="mx-2"
          >
            <a
              :href="link.url"
              rel="noopener noreferrer"
            >{{ link.name }}</a>
          </span>
        </div>
      </div>
    </div>

    <!-- Explanation Modal -->
    <div
      v-if="showExplanationModal"
      class="modal fade show d-block"
      tabindex="-1"
      style="background-color: rgba(0, 0, 0, 0.6);"
      @click.self="showExplanationModal = false"
    >
      <div class="modal-dialog modal-dialog-centered modal-lg">
        <div class="modal-content shadow-lg border-primary-subtle">
          <div class="modal-header bg-primary-subtle py-2">
            <!-- Safe: Trusted internal translation string from i18n.yaml -->
            <!-- eslint-disable vue/no-v-html -->
            <!-- nosemgrep: javascript.vue.security.audit.xss.templates.avoid-v-html.avoid-v-html -->
            <h5
              class="modal-title fw-bold text-primary-emphasis mb-0 d-flex align-items-center"
              v-html="$t('title-explanation')"
            />
            <!-- eslint-enable vue/no-v-html -->
            <button
              type="button"
              class="btn-close"
              aria-label="Close"
              @click="showExplanationModal = false"
            />
          </div>
          <div class="modal-body p-4">
            <ul>
              <li
                v-for="(explanation, idx) in $tm('items-explanation')"
                :key="`idx${idx}`"
              >
                {{ explanation }}
              </li>
            </ul>
          </div>
          <div class="modal-footer py-2">
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              @click="showExplanationModal = false"
            >
              Close
            </button>
          </div>
        </div>
      </div>
    </div>

    <app-login-modal />
  </div>
</template>

<script lang="ts">
import { isNavigationFailure, NavigationFailureType } from 'vue-router'
import AppLoginModal from './components/login-modal.vue'
import AppNavbar from './components/navbar.vue'
import { defineComponent } from 'vue'
import { initAuthSession } from './auth'
import { isSafeURL } from './helpers'

export default defineComponent({
  components: { AppLoginModal, AppNavbar },

  computed: {
    isSecureEnvironment(): boolean {
      return Boolean(window.crypto?.subtle)
    },

    safeError(): string {
      return (this.error || '').replace(/&hellip;/g, '\u2026')
    },

    safeFooterLinks(): Array<{ name: string; url: string }> {
      const links = this.customize?.footerLinks
      if (!Array.isArray(links)) {
        return []
      }
      return links.filter((link: any) => link && isSafeURL(link.url))
    },

    version(): string {
      return window.version
    },
  },

  created() {
    this.navigate('/')
  },

  data() {
    return {
      customize: {} as any,
      error: '' as string | null,
      showExplanationModal: false,
      theme: 'auto',
    }
  },

  methods: {
    displayError(error: string | null) {
      this.error = error
    },

    // hashLoad reacts on a changed window hash an starts the diplaying of the secret
    hashLoad() {
      let hash: string
      try {
        hash = decodeURIComponent(window.location.hash)
      } catch {
        this.error = this.$t('alert-something-went-wrong')
        return
      }
      if (hash.length === 0) {
        return
      }

      const parts = hash.substring(1).split('|')
      const secretId = parts[0]
      let securePassword = null as string | null

      if (parts.length === 2) {
        securePassword = parts[1]
      }

      this.navigate({
        path: '/secret',
        query: {
          secretId,
          securePassword,
        },
      })
    },

    navigate(to: string | any): void {
      this.error = ''
      this.$router.replace(to).catch(err => {
        if (isNavigationFailure(err, NavigationFailureType.duplicated)) {
          // Hide duplicate nav errors
          return
        }
        throw err
      })
    },
  },

  // Trigger initialization functions
  mounted() {
    this.customize = window.OTSCustomize
    void initAuthSession()

    window.onhashchange = this.hashLoad
    this.hashLoad()

    if (!this.isSecureEnvironment) {
      this.error = this.$t('alert-insecure-environment')
    }

    this.theme = window.getThemeFromStorage()
    window
      .matchMedia('(prefers-color-scheme: light)')
      .addEventListener('change', () => {
        window.refreshTheme()
      })
  },

  name: 'App',

  watch: {
    theme(to): void {
      window.setTheme(to)
    },
  },
})
</script>
