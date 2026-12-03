<template>
  <div
    v-if="authState.showLoginModal"
    id="otsLoginModal"
    class="modal fade show d-block"
    tabindex="-1"
    role="dialog"
    aria-modal="true"
    aria-labelledby="otsLoginModalTitle"
    style="background-color: rgba(0, 0, 0, 0.6);"
    @click.self="closeModal"
    @keydown.esc="closeModal"
  >
    <div class="modal-dialog modal-dialog-centered">
      <div class="modal-content shadow-lg border-primary-subtle">
        <div class="modal-header bg-primary-subtle py-2">
          <h5
            id="otsLoginModalTitle"
            class="modal-title fw-bold text-primary-emphasis mb-0 d-flex align-items-center"
          >
            <i class="fas fa-shield-halved me-2" /> Sign In to OTS
          </h5>
          <button
            type="button"
            class="btn-close"
            aria-label="Close"
            :disabled="submitting"
            @click="closeModal"
          />
        </div>
        <form @submit.prevent="submitLogin">
          <div class="modal-body p-4">
            <div
              v-if="errorMsg"
              class="alert alert-danger py-2"
              role="alert"
            >
              <i class="fas fa-circle-exclamation me-1" /> {{ errorMsg }}
            </div>
            <div class="mb-3">
              <label
                for="loginUsername"
                class="form-label fw-semibold"
              >Username</label>
              <input
                id="loginUsername"
                ref="usernameInput"
                v-model="username"
                type="text"
                class="form-control"
                autocomplete="username"
                required
                :disabled="submitting"
              >
            </div>
            <div class="mb-2">
              <label
                for="loginPassword"
                class="form-label fw-semibold"
              >Password</label>
              <div class="input-group">
                <input
                  id="loginPassword"
                  v-model="password"
                  :type="showPassword ? 'text' : 'password'"
                  class="form-control"
                  autocomplete="current-password"
                  required
                  :disabled="submitting"
                >
                <button
                  type="button"
                  class="btn btn-outline-secondary"
                  :aria-label="showPassword ? 'Hide password' : 'Show password'"
                  @click="showPassword = !showPassword"
                >
                  <i :class="showPassword ? 'fas fa-eye-slash' : 'fas fa-eye'" />
                </button>
              </div>
            </div>
          </div>
          <div class="modal-footer py-2">
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              :disabled="submitting"
              @click="closeModal"
            >
              Cancel
            </button>
            <button
              id="otsLoginSubmitBtn"
              type="submit"
              class="btn btn-primary btn-sm"
              :disabled="submitting || !username.trim() || !password"
            >
              <template v-if="submitting">
                <i class="fa-solid fa-spinner fa-spin-pulse me-1" /> Signing In...
              </template>
              <template v-else>
                <i class="fas fa-right-to-bracket me-1" /> Sign In
              </template>
            </button>
          </div>
        </form>
      </div>
    </div>
  </div>
</template>

<script lang="ts">
import { authState, closeLoginModal, loginWithPassword } from '../auth'
import { defineComponent } from 'vue'

export default defineComponent({
  computed: {
    authState() {
      return authState
    },
  },

  data() {
    return {
      errorMsg: '',
      password: '',
      showPassword: false,
      submitting: false,
      username: '',
    }
  },

  methods: {
    closeModal(): void {
      if (this.submitting) {
        return
      }
      this.errorMsg = ''
      this.password = ''
      this.username = ''
      closeLoginModal()
    },

    async submitLogin(): Promise<void> {
      const trimmedUser = this.username.trim()
      if (!trimmedUser || !this.password || this.submitting) {
        return
      }
      this.errorMsg = ''
      this.submitting = true
      try {
        const res = await loginWithPassword(trimmedUser, this.password)
        if (!res.ok) {
          this.errorMsg = res.error || 'Invalid username or password'
          return
        }
        this.password = ''
        this.username = ''
      } finally {
        this.submitting = false
      }
    },
  },

  name: 'AppLoginModal',

  watch: {
    'authState.showLoginModal'(opened: boolean): void {
      if (opened) {
        this.errorMsg = ''
        this.password = ''
        this.username = ''
        this.showPassword = false
        this.$nextTick(() => {
          (this.$refs.usernameInput as HTMLInputElement | undefined)?.focus()
        })
      }
    },
  },
})
</script>
