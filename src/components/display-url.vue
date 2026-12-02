<template>
  <div :class="burned ? 'card border-danger-subtle shadow-sm mb-3' : 'card border-success-subtle mb-3'">
    <!-- Safe: Trusted internal translation string from i18n.yaml -->
    <!-- nosemgrep: javascript.vue.security.audit.xss.templates.avoid-v-html.avoid-v-html -->
    <div :class="burned ? 'card-header bg-danger-subtle text-danger-emphasis d-flex justify-content-between align-items-center py-2 fw-bold' : 'card-header bg-success-subtle d-flex justify-content-between align-items-center py-2'">
      <!-- Safe: Trusted internal translation string from i18n.yaml -->
      <!-- nosemgrep: javascript.vue.security.audit.xss.templates.avoid-v-html.avoid-v-html -->
      <!-- eslint-disable vue/no-v-html -->
      <span
        v-if="!burned"
        v-html="$t('title-secret-created')"
      />
      <!-- eslint-enable vue/no-v-html -->
      <span
        v-else
        class="d-flex align-items-center"
      >
        <i class="fas fa-fire me-2 text-danger" /> Secret Permanently Burned
      </span>
      <app-message-modal-button
        v-if="!burned"
        :secret-url="secretUrl"
        :short-url="shortUrl"
        :secure-password="securePassword"
        :burn-time="burnTime"
        :expires-at="expiresAt"
      />
    </div>
    <div
      v-if="!burned"
      class="card-body"
    >
      <ul
        class="nav nav-tabs mb-3"
        role="tablist"
      >
        <li
          class="nav-item"
          role="presentation"
        >
          <button
            :class="['nav-link', { active: deliveryTab === 'single' }]"
            type="button"
            role="tab"
            @click="deliveryTab = 'single'"
          >
            <i class="fas fa-link me-1" /> Single Link
          </button>
        </li>
        <li
          class="nav-item"
          role="presentation"
        >
          <button
            :class="['nav-link', { active: deliveryTab === 'split' }]"
            type="button"
            role="tab"
            @click="deliveryTab = 'split'"
          >
            <i class="fas fa-shield-halved me-1" /> Split-Channel Delivery
          </button>
        </li>
      </ul>

      <div v-if="deliveryTab === 'single'">
        <!-- Safe: Trusted internal translation string from i18n.yaml -->
        <!-- nosemgrep: javascript.vue.security.audit.xss.templates.avoid-v-html.avoid-v-html -->
        <!-- eslint-disable-next-line vue/no-v-html -->
        <p v-html="$t('text-pre-url')" />
        <div class="input-group mb-2">
          <input
            ref="secretUrl"
            class="form-control font-monospace"
            type="text"
            readonly
            :value="secretUrl"
            @focus="selectURL"
          >
          <app-clipboard-button
            :content="secretUrl"
            :title="$t('tooltip-copy-full-link')"
          />
          <app-qr-button
            :qr-content="secretUrl"
            :title="$t('tooltip-qr-code')"
          />
        </div>
      </div>

      <div
        v-else
        class="card bg-body-tertiary mb-2"
      >
        <div class="card-body p-3">
          <p class="small text-body-secondary mb-2">
            Send the link and decryption key through two separate communication channels for enhanced zero-trust security.
          </p>
          <div class="row g-2">
            <div class="col-md-7">
              <label class="form-label small mb-1">Short Link (without key):</label>
              <div class="input-group input-group-sm">
                <input
                  class="form-control font-monospace"
                  type="text"
                  readonly
                  :value="shortUrl"
                >
                <app-clipboard-button
                  :content="shortUrl"
                  :title="$t('tooltip-copy-short-link')"
                />
              </div>
            </div>
            <div class="col-md-5">
              <label class="form-label small mb-1">Decryption Key:</label>
              <div class="input-group input-group-sm">
                <input
                  class="form-control font-monospace"
                  type="text"
                  readonly
                  :value="securePassword"
                >
                <app-clipboard-button
                  :content="securePassword"
                  :title="$t('tooltip-copy-decryption-key')"
                />
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- Burn Confirmation Modal Popup (Sender) -->
      <app-burn-modal
        :show="showBurnModal"
        :is-burning="burnRunning"
        :secret-id="secretId"
        @close="showBurnModal = false"
        @confirm="confirmBurnSecret"
      />
    </div>
    <div
      v-if="!burned"
      class="card-footer bg-body-tertiary d-flex flex-wrap justify-content-between align-items-center gap-2 py-2"
    >
      <div class="d-flex flex-wrap align-items-center gap-2 small">
        <template v-if="expiresAt">
          <span>{{ $t('text-burn-time') }} <strong>{{ expiresAt.toLocaleString() }}</strong></span>
          <span
            v-if="countdownText"
            class="badge bg-warning-subtle text-warning-emphasis border border-warning-subtle font-monospace px-2 py-1"
          >
            <i class="fas fa-clock me-1" /> Expires in {{ countdownText }}
          </span>
        </template>
      </div>
      <button
        type="button"
        class="btn btn-outline-danger btn-sm"
        :title="$t('tooltip-burn-secret')"
        @click="showBurnModal = true"
      >
        <i class="fas fa-fire me-1" /> {{ $t('tooltip-burn-secret') }}
      </button>
    </div>
    <app-burned-display v-else />
  </div>
</template>

<script lang="ts">
import appBurnedDisplay from './burned-display.vue'
import appBurnModal from './burn-modal.vue'
import appClipboardButton from './clipboard-button.vue'
import appMessageModalButton from './message-modal.vue'
import appQrButton from './qr-button.vue'
import { defineComponent } from 'vue'

export default defineComponent({
  components: { appBurnModal, appBurnedDisplay, appClipboardButton, appMessageModalButton, appQrButton },

  computed: {
    burnTime(): string {
      if (!this.expiresAt) {
        return ''
      }
      try {
        return this.expiresAt.toLocaleString(undefined, {
          day: 'numeric',
          hour: 'numeric',
          minute: '2-digit',
          month: 'numeric',
          second: '2-digit',
          timeZoneName: 'short',
          year: 'numeric',
        })
      } catch {
        return this.expiresAt.toLocaleString()
      }
    },

    secretUrl(): string {
      return [
        window.location.href.split('#')[0],
        encodeURIComponent([this.secretId, this.securePassword].join('|')),
      ].join('#')
    },

    shortUrl(): string {
      return [
        window.location.href.split('#')[0],
        encodeURIComponent(this.secretId),
      ].join('#')
    },
  },

  data() {
    return {
      burnRunning: false,
      burned: false,
      countdownText: '',
      deliveryTab: 'single',
      showBurnModal: false,
      timerId: null as number | null,
    }
  },

  emits: ['error'],

  methods: {
    confirmBurnSecret(): Promise<void> {
      if (this.burnRunning) {
        return Promise.resolve()
      }
      this.burnRunning = true
      return fetch(`/api/burn/${this.secretId}`, { method: 'POST' })
        .then(resp => {
          if (!resp.ok) {
            this.$emit('error', this.$t('alert-something-went-wrong'))
            return
          }
          this.burned = true
          this.showBurnModal = false
        })
        .catch(() => {
          this.$emit('error', this.$t('alert-something-went-wrong'))
        })
        .finally(() => {
          this.burnRunning = false
        })
    },

    selectURL(): void {
      (this.$refs.secretUrl as HTMLInputElement | undefined)?.select()
    },

    updateCountdown(): void {
      if (!this.expiresAt) {
        this.countdownText = ''
        return
      }
      const diffMs = this.expiresAt.getTime() - Date.now()
      if (diffMs <= 0) {
        this.countdownText = 'Expired'
        return
      }
      const totalSec = Math.floor(diffMs / 1000)
      const h = Math.floor(totalSec / 3600)
      const m = Math.floor(totalSec % 3600 / 60)
      const s = totalSec % 60
      if (h > 0) {
        this.countdownText = `${h}h ${m}m ${s}s`
      } else if (m > 0) {
        this.countdownText = `${m}m ${s}s`
      } else {
        this.countdownText = `${s}s`
      }
    },
  },

  mounted(): void {
    // Give the interface a moment to transition and focus safely
    window.setTimeout(() => {
      (this.$refs.secretUrl as HTMLInputElement | undefined)?.focus?.()
    }, 100)
    this.updateCountdown()
    this.timerId = window.setInterval(() => this.updateCountdown(), 1000)
  },

  name: 'AppDisplayURL',

  props: {
    expiresAt: {
      default: null,
      required: false,
      type: Date,
    },

    secretId: {
      required: true,
      type: String,
    },

    securePassword: {
      required: true,
      type: String,
    },
  },

  unmounted(): void {
    if (this.timerId) {
      window.clearInterval(this.timerId)
    }
  },
})
</script>
