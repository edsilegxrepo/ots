<template>
  <div :class="burned ? 'card border-danger-subtle shadow-sm mb-3' : 'card border-success-subtle mb-3'">
    <!-- Safe: Trusted internal translation string from i18n.yaml -->
    <!-- nosemgrep: javascript.vue.security.audit.xss.templates.avoid-v-html.avoid-v-html -->
    <div :class="burned ? 'card-header bg-danger-subtle text-danger-emphasis d-flex justify-content-between align-items-center py-2 fw-bold' : 'card-header bg-success-subtle d-flex justify-content-between align-items-center py-2'">
      <!-- Safe: Trusted internal translation string from i18n.yaml -->
      <!-- eslint-disable vue/no-v-html -->
      <!-- nosemgrep: javascript.vue.security.audit.xss.templates.avoid-v-html.avoid-v-html -->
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
        :secret-id-prop="secretId"
        :notify-token="notifyToken"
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
            @click="selectDeliveryTab('single')"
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
            @click="selectDeliveryTab('split')"
          >
            <i class="fas fa-shield-halved me-1" /> Split-Channel Delivery
            <span
              v-if="serverEmailAvailable"
              class="badge bg-primary-subtle text-primary border border-primary-subtle ms-1"
            >Email Ready</span>
          </button>
        </li>
      </ul>

      <div v-if="deliveryTab === 'single'">
        <!-- Safe: Trusted internal translation string from i18n.yaml -->
        <!-- eslint-disable vue/no-v-html -->
        <!-- nosemgrep: javascript.vue.security.audit.xss.templates.avoid-v-html.avoid-v-html -->
        <p v-html="$t('text-pre-url')" />
        <!-- eslint-enable vue/no-v-html -->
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
              <label class="form-label small fw-semibold mb-1">
                <span class="badge bg-primary-subtle text-primary me-1">Step 1</span> Short Link (Channel 1 — no key):
              </label>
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
            <div
              :class="[
                'col-md-5',
                lastEmailedRecipient ? 'p-2 rounded border border-success bg-success-subtle bg-opacity-10' : '',
              ]"
            >
              <label class="form-label small fw-semibold mb-1">
                <span :class="['badge me-1', lastEmailedRecipient ? 'bg-success text-white' : 'bg-secondary-subtle text-secondary-emphasis']">Step 2</span>
                Decryption Key (Channel 2):
              </label>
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
              <div
                v-if="lastEmailedRecipient"
                id="otsSplitStep2Prompt"
                class="small text-success fw-semibold mt-1"
              >
                <i class="fas fa-arrow-up me-1" /> Channel 1 emailed to {{ lastEmailedRecipient }} — now share this key separately (chat/SMS/phone).
              </div>
            </div>
          </div>

          <!-- Server-Side Dual-Channel Email (Channel 1 Short Link ONLY) -->
          <div
            v-if="serverEmailAvailable"
            class="mt-3 pt-2 border-top"
          >
            <form
              class="row g-2 align-items-center"
              @submit.prevent="sendDualChannelServerEmail"
            >
              <div class="col-sm">
                <input
                  id="otsDualChannelEmailInput"
                  v-model.trim="dualChannelRecipientEmail"
                  class="form-control form-control-sm"
                  type="email"
                  placeholder="Recipient email (Channel 1 Short Link only — key is never sent)"
                  required
                >
              </div>
              <div class="col-sm-auto">
                <button
                  id="otsSendDualChannelEmailBtn"
                  type="submit"
                  class="btn btn-outline-primary btn-sm"
                  :disabled="emailSending"
                >
                  <i class="fas fa-paper-plane me-1" />
                  {{ emailSending ? 'Sending...' : 'Email Channel-1 Link' }}
                </button>
              </div>
            </form>
            <div
              v-if="emailFeedback"
              :class="['small mt-1', emailError ? 'text-danger' : 'text-success']"
            >
              {{ emailFeedback }}
            </div>
          </div>
        </div>
      </div>

      <!-- Optional Read Receipt Status Tracker -->
      <div
        v-if="receiptToken"
        class="alert alert-light border py-2 px-3 mt-2 mb-0 d-flex flex-wrap justify-content-between align-items-center gap-2 small"
      >
        <div>
          <strong>Read Receipt Status:</strong>
          <span
            :class="[
              'badge ms-1 text-uppercase',
              receiptStatus === 'revealed'
                ? 'bg-success'
                : receiptStatus === 'burned'
                  ? 'bg-danger'
                  : 'bg-secondary-subtle text-secondary-emphasis',
            ]"
          >
            {{ receiptStatus || 'unread' }}
          </span>
          <span
            v-if="receiptAccessedAt"
            class="ms-2 text-secondary"
          >
            Revealed: {{ receiptAccessedAt }}
          </span>
          <span
            v-if="receiptBurnedAt"
            class="ms-2 text-danger"
          >
            Burned: {{ receiptBurnedAt }}
          </span>
          <span
            v-if="receiptError"
            class="ms-2 text-danger"
          >
            {{ receiptError }}
          </span>
        </div>
        <button
          id="otsRefreshReceiptStatusBtn"
          type="button"
          class="btn btn-outline-secondary btn-sm py-0 px-2"
          :disabled="receiptLoading"
          @click="refreshReceiptStatus"
        >
          <i class="fas fa-rotate-right me-1" /> {{ receiptLoading ? 'Checking...' : 'Check Status' }}
        </button>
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
import { canUseServerEmail, sendChannelOneServerEmail } from '../notify'
import appBurnedDisplay from './burned-display.vue'
import appBurnModal from './burn-modal.vue'
import appClipboardButton from './clipboard-button.vue'
import appMessageModalButton from './message-modal.vue'
import appQrButton from './qr-button.vue'
import { authState } from '../auth'
import { defineComponent } from 'vue'

export default defineComponent({
  components: { appBurnModal, appBurnedDisplay, appClipboardButton, appMessageModalButton, appQrButton },

  computed: {
    authState() {
      return authState
    },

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

    serverEmailAvailable(): boolean {
      return canUseServerEmail(this.authState)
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
      deliveryTab: canUseServerEmail(authState) ? 'split' : 'single',
      deliveryTabTouched: false,
      dualChannelRecipientEmail: '',
      emailError: false,
      emailFeedback: '',
      emailSending: false,
      lastEmailedRecipient: '',
      receiptAccessedAt: '',
      receiptBurnedAt: '',
      receiptError: '',
      receiptLoading: false,
      receiptStatus: '',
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

    async refreshReceiptStatus(): Promise<void> {
      if (!this.receiptToken || this.receiptLoading) {
        return
      }
      this.receiptLoading = true
      this.receiptError = ''
      try {
        const resp = await fetch(`/api/receipt/status?token=${encodeURIComponent(this.receiptToken)}`, {
          credentials: 'same-origin',
        })
        const data = await resp
          .json()
          .catch(() => ({}))
        if (!resp.ok) {
          this.receiptError = data.error || 'Unable to retrieve receipt status'
          return
        }
        if (data.status) {
          this.receiptStatus = data.status
        }
        if (data.accessed_at) {
          this.receiptAccessedAt = new Date(data.accessed_at).toLocaleString()
        }
        if (data.burned_at) {
          this.receiptBurnedAt = new Date(data.burned_at).toLocaleString()
        }
      } catch {
        this.receiptError = 'Network error checking receipt status'
      } finally {
        this.receiptLoading = false
      }
    },

    selectDeliveryTab(tab: 'single' | 'split'): void {
      this.deliveryTab = tab
      this.deliveryTabTouched = true
    },

    selectURL(): void {
      (this.$refs.secretUrl as HTMLInputElement | undefined)?.select()
    },

    async sendDualChannelServerEmail(): Promise<void> {
      const targetEmail = this.dualChannelRecipientEmail
      if (!targetEmail || this.emailSending) {
        return
      }
      this.emailSending = true
      this.emailFeedback = ''
      this.emailError = false
      const result = await sendChannelOneServerEmail({
        expiresAt: this.expiresAt,
        notifyToken: this.notifyToken,
        recipientEmail: targetEmail,
        secretId: this.secretId,
      })
      this.emailSending = false
      if (!result.ok) {
        this.emailError = true
        this.emailFeedback = result.error || 'Failed to dispatch Channel-1 notification email'
        return
      }
      this.lastEmailedRecipient = targetEmail
      this.emailFeedback = `Channel-1 short link emailed to ${targetEmail} (decryption key excluded).`
      this.dualChannelRecipientEmail = ''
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

    notifyToken: {
      default: '',
      required: false,
      type: String,
    },

    receiptToken: {
      default: '',
      required: false,
      type: String,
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

  watch: {
    serverEmailAvailable(avail: boolean): void {
      if (avail && !this.deliveryTabTouched) {
        this.deliveryTab = 'split'
      }
    },
  },
})
</script>
