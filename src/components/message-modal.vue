<!--
  AppMessageModalButton Component

  Objectives:
  - Renders the [ Generate Message ] modal trigger button and interactive enterprise message modal.
  - Supports 4 template modes (Full Link, Dual Link, Dual Key, Combined Chat) and 4 output formats (Text, HTML, Markdown, JSON).
  - Uses 100% reactive Vue state (showModal & activeTab) for reliable rendering without external jQuery/Bootstrap event binding.
-->
<template>
  <div>
    <!-- Trigger Button -->
    <button
      class="btn btn-success btn-sm text-white shadow-sm fw-semibold"
      type="button"
      :title="$t('tooltip-generate-message')"
      @click="showModal = true"
    >
      <i class="fas fa-envelope-open-text fa-fw me-1" />
      <span class="d-none d-md-inline">{{ $t('btn-generate-message') }}</span>
    </button>

    <!-- Enterprise Message Modal -->
    <div
      v-if="showModal"
      class="modal fade show d-block"
      tabindex="-1"
      style="background-color: rgba(0, 0, 0, 0.6);"
      @click.self="showModal = false"
    >
      <div class="modal-dialog modal-lg modal-dialog-centered">
        <div class="modal-content shadow-lg border-info-subtle">
          <div class="modal-header bg-info-subtle py-2">
            <h5 class="modal-title fw-bold text-info-emphasis mb-0 d-flex align-items-center">
              <i class="fas fa-file-signature me-2" />{{ $t('title-message-modal') }}
            </h5>
            <button
              type="button"
              class="btn-close"
              aria-label="Close"
              @click="showModal = false"
            />
          </div>
          <div class="modal-body">
            <!-- Format Selector Controls -->
            <div class="d-flex flex-wrap justify-content-between align-items-center mb-3 gap-2">
              <!-- Nav Tabs (Data-Driven) -->
              <ul
                class="nav nav-pills"
                role="tablist"
              >
                <li
                  v-for="tab in deliveryTabs"
                  :key="tab.id"
                  class="nav-item"
                  role="presentation"
                >
                  <button
                    :class="['nav-link', { active: activeTab === tab.id }]"
                    type="button"
                    role="tab"
                    @click="activeTab = tab.id; mailtoFallbackNotice = ''"
                  >
                    <i :class="[tab.iconClass, 'me-1']" /> {{ tab.navLabel }}
                  </button>
                </li>
              </ul>

              <!-- Format Switcher Radio Group -->
              <div
                class="btn-group btn-group-sm"
                role="group"
                aria-label="Format Switcher"
              >
                <input
                  id="fmtText"
                  v-model="selectedFormat"
                  type="radio"
                  class="btn-check"
                  name="formatOpts"
                  value="text"
                  autocomplete="off"
                >
                <label
                  class="btn btn-outline-primary"
                  for="fmtText"
                ><i class="fas fa-file-lines me-1" /> Text</label>

                <input
                  id="fmtHTML"
                  v-model="selectedFormat"
                  type="radio"
                  class="btn-check"
                  name="formatOpts"
                  value="html"
                  autocomplete="off"
                >
                <label
                  class="btn btn-outline-primary"
                  for="fmtHTML"
                ><i class="fas fa-code me-1" /> HTML</label>

                <input
                  id="fmtMD"
                  v-model="selectedFormat"
                  type="radio"
                  class="btn-check"
                  name="formatOpts"
                  value="md"
                  autocomplete="off"
                >
                <label
                  class="btn btn-outline-primary"
                  for="fmtMD"
                ><i class="fab fa-markdown me-1" /> Markdown</label>

                <input
                  id="fmtJSON"
                  v-model="selectedFormat"
                  type="radio"
                  class="btn-check"
                  name="formatOpts"
                  value="json"
                  autocomplete="off"
                >
                <label
                  class="btn btn-outline-primary"
                  for="fmtJSON"
                ><i class="fas fa-file-code me-1" /> JSON</label>
              </div>
            </div>

            <!-- Tab Content (Single Data-Driven Panel) -->
            <div class="tab-content">
              <div
                v-if="currentTab"
                class="tab-pane active show"
                role="tabpanel"
              >
                <p class="small text-secondary mb-2">
                  {{ currentTab.description }} (Format: {{ formatLabel }}).
                </p>
                <div
                  v-if="selectedFormat !== 'html' || showHTMLCode"
                  class="position-relative mb-2"
                >
                  <textarea
                    class="form-control font-monospace small"
                    :rows="currentTab.rows"
                    readonly
                    :value="currentTab.content"
                  />
                </div>
                <!-- Safe: Preview HTML sanitized via DOMPurify inside sanitizePreviewHTML -->
                <!-- eslint-disable vue/no-v-html -->
                <!-- nosemgrep: javascript.vue.security.audit.xss.templates.avoid-v-html.avoid-v-html -->
                <div
                  v-if="selectedFormat === 'html'"
                  :id="currentTab.previewId"
                  class="rendered-html-preview border rounded p-3 mb-2 bg-body-tertiary text-body shadow-sm"
                  v-html="sanitizePreviewHTML(currentTab.content)"
                />
                <!-- eslint-enable vue/no-v-html -->
                <div
                  v-if="activeTab === 'dual-link' && serverEmailAvailable"
                  class="card bg-body-tertiary border mb-2"
                >
                  <div class="card-body p-2">
                    <form
                      class="row g-2 align-items-center"
                      @submit.prevent="sendModalChannelOneEmail"
                    >
                      <div class="col-sm">
                        <input
                          id="otsModalDualChannelEmailInput"
                          v-model.trim="modalRecipientEmail"
                          class="form-control form-control-sm"
                          type="email"
                          placeholder="Send Channel-1 short link via OTS Server Email (key excluded)"
                          required
                        >
                      </div>
                      <div class="col-sm-auto">
                        <button
                          id="otsModalSendDualChannelEmailBtn"
                          type="submit"
                          class="btn btn-primary btn-sm"
                          :disabled="modalEmailSending"
                        >
                          <i class="fas fa-paper-plane me-1" />
                          {{ modalEmailSending ? 'Sending...' : 'Send via Server Email' }}
                        </button>
                      </div>
                    </form>
                    <div
                      v-if="modalEmailFeedback"
                      :class="['small mt-1', modalEmailError ? 'text-danger' : 'text-success']"
                    >
                      {{ modalEmailFeedback }}
                    </div>
                  </div>
                </div>
                <div
                  v-if="mailtoFallbackNotice"
                  id="otsMailtoFallbackAlert"
                  class="alert alert-warning py-2 px-3 small mb-2"
                  role="alert"
                >
                  <i class="fas fa-clipboard-check me-1" /> {{ mailtoFallbackNotice }}
                </div>
                <div
                  v-if="activeTab === 'dual-key' || activeTab === 'dual-combined'"
                  id="otsMailtoChannelGuardNotice"
                  class="small text-secondary mb-2"
                >
                  <i class="fas fa-shield-halved me-1" /> Share Channel-2 decryption keys via chat, SMS, or copy — email launch is disabled here to protect 2-phase separation.
                </div>
                <div class="d-flex flex-wrap justify-content-end gap-2">
                  <button
                    v-if="selectedFormat === 'html'"
                    type="button"
                    class="btn btn-outline-danger shadow-sm"
                    @click="showHTMLCode = !showHTMLCode"
                  >
                    <i :class="showHTMLCode ? 'fas fa-eye me-1' : 'fas fa-code me-1'" />
                    {{ showHTMLCode ? 'Hide Code' : 'Show Code' }}
                  </button>
                  <button
                    v-if="selectedFormat === 'html'"
                    type="button"
                    class="btn shadow-sm"
                    :class="copyRichSuccess ? 'btn-success text-white' : 'btn-outline-success'"
                    title="Copy formatted rich text to paste rendered cards into Outlook, Teams, Word, or Slack"
                    @click="copyFormattedHTML(currentTab.content)"
                  >
                    <i :class="copyRichSuccess ? 'fas fa-check me-1' : 'fas fa-wand-magic-sparkles me-1'" />
                    {{ copyRichSuccess ? 'Copied Formatted HTML!' : 'Copy Formatted HTML' }}
                  </button>
                  <template v-if="mailtoAllowedOnTab">
                    <a
                      v-if="!mailtoMeta.tooLong"
                      id="otsOpenEmailClientBtn"
                      class="btn btn-outline-primary shadow-sm"
                      :href="mailtoMeta.href"
                      title="Open plain-text draft in desktop email app (best-effort; requires OS mail handler)"
                    >
                      <i class="fas fa-envelope me-1" /> Open Email Client
                    </a>
                    <button
                      v-else
                      id="otsOpenEmailClientBtn"
                      type="button"
                      class="btn btn-outline-warning shadow-sm"
                      title="Message exceeds 1,800-character mailto URL limit — click to copy full untruncated message"
                      @click="copyOversizedMailtoFallback"
                    >
                      <i class="fas fa-copy me-1" /> Copy Full Message (Too Long for Email Link)
                    </button>
                  </template>
                  <app-clipboard-button
                    :content="currentTab.content"
                    :title="currentTab.copyTitle"
                    :show-label="true"
                    :label-text="currentTab.copyLabel"
                  />
                </div>
              </div>
            </div>
          </div>
          <div class="modal-footer py-2">
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              @click="showModal = false"
            >
              Close
            </button>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<script lang="ts">
import { canUseServerEmail, extractSecretIdFromURL, sendChannelOneServerEmail } from '../notify'
import { escapeHTML, sanitizeURL } from '../helpers'
import AppClipboardButton from './clipboard-button.vue'
import { authState } from '../auth'
import { defineComponent } from 'vue'
import DOMPurify from 'dompurify'

export default defineComponent({
  components: { AppClipboardButton },

  computed: {
    authState() {
      return authState
    },

    combinedChatTemplate(): string {
      const expNote = this.burnTime
        ? `Secret expires on ${this.burnTime}.`
        : 'Secret expires according to configured retention policy.'

      if (this.selectedFormat === 'json') {
        return JSON.stringify(
          {
            burn_on_read: true,
            decryption_key: this.securePassword,
            expiration: this.isoExpiration,
            header: `DUAL-CHANNEL SECURE DELIVERY NOTICE [${this.secretId}]`,
            secret_id: this.secretId,
            short_url: this.shortUrl,
            type: 'dual_channel_combined_notice',
          },
          null,
          2,
        )
      }

      if (this.selectedFormat === 'html') {
        const safeID = escapeHTML(this.secretId)
        const safeNote = escapeHTML(expNote)
        const safeHref = escapeHTML(sanitizeURL(this.shortUrl))
        const safeLabel = escapeHTML(this.shortUrl)
        const safeKey = escapeHTML(this.securePassword)
        return `<div style="font-family: Arial, sans-serif; border: 1px solid #0dcaf0; border-radius: 6px; padding: 15px; background-color: #f8f9fa;">
  <h4 style="color: #055160; margin-top: 0;">DUAL-CHANNEL SECURE DELIVERY NOTICE [${safeID}]</h4>
  <div style="background-color: #e7f1ff; border-left: 4px solid #0dcaf0; padding: 8px; margin-bottom: 10px; font-size: 13px;">
    <strong>NOTE:</strong> ${safeNote}
  </div>
  <p style="margin-bottom: 5px;"><strong>Link (Channel 1):</strong> <a href="${safeHref}">${safeLabel}</a></p>
  <p style="margin-bottom: 10px;"><strong>Key (Channel 2):</strong> <code>${safeKey}</code></p>
  <p style="font-size: 12px; color: #6c757d; margin: 0;">NOTICE: Opening the link decrypts and burns the secret immediately.</p>
</div>`
      }

      if (this.selectedFormat === 'md') {
        return `### DUAL-CHANNEL SECURE DELIVERY NOTICE [${this.secretId}]\n\n> [!WARNING]\n> ${expNote}\n\n- **Link (Channel 1):** ${this.shortUrl}\n- **Key  (Channel 2):** \`${this.securePassword}\` \n\n*NOTICE: Opening the link decrypts and burns the secret immediately.*`
      }

      // Plain Text Default
      return `\`\`\`\n===================================================================\n       DUAL-CHANNEL SECURE DELIVERY NOTICE [${this.secretId}]\n===================================================================\n\nNOTE: ${expNote}\n\n  Link (Channel 1): ${this.shortUrl}\n  Key  (Channel 2): ${this.securePassword}\n\nNOTICE: Opening the link decrypts and burns the secret immediately.\n===================================================================\n\`\`\``
    },

    currentTab() {
      return this.deliveryTabs.find(t => t.id === this.activeTab) || this.deliveryTabs[0]
    },

    deliveryTabs(): Array<{
      content: string
      copyLabel: string
      copyTitle: string
      description: string
      iconClass: string
      id: string
      navLabel: string
      previewId: string
      rows: number
    }> {
      return [
        {
          content: this.fullLinkTemplate,
          copyLabel: 'Copy Message',
          copyTitle: 'Copy Full Link Message',
          description: 'Complete delivery template containing full secret decryption URL.',
          iconClass: 'fas fa-link',
          id: 'full-link',
          navLabel: 'Full Link',
          previewId: 'preview-tab1',
          rows: 10,
        },
        {
          content: this.dualLinkTemplate,
          copyLabel: 'Copy Link Message',
          copyTitle: 'Copy Dual Link Message',
          description: 'Channel 1 Template (Email/Ticket): Short link without key.',
          iconClass: 'fas fa-shield-halved',
          id: 'dual-link',
          navLabel: 'Dual (Link)',
          previewId: 'preview-tab2',
          rows: 10,
        },
        {
          content: this.dualKeyTemplate,
          copyLabel: 'Copy Key Message',
          copyTitle: 'Copy Decryption Key Message',
          description: 'Channel 2 Template (SMS/Teams/Slack): Decryption key only.',
          iconClass: 'fas fa-key',
          id: 'dual-key',
          navLabel: 'Dual (Key)',
          previewId: 'preview-tab3',
          rows: 8,
        },
        {
          content: this.combinedChatTemplate,
          copyLabel: 'Copy Combined Notice',
          copyTitle: 'Copy Combined Chat Notice',
          description: 'Combined notice formatted for instant pasting into internal chat tools or API pipelines.',
          iconClass: 'fas fa-comments',
          id: 'dual-combined',
          navLabel: 'Combined Chat',
          previewId: 'preview-tab4',
          rows: 8,
        },
      ]
    },

    dualKeyTemplate(): string {
      const expNote = this.burnTime
        ? `Secret expires on ${this.burnTime}.`
        : 'Secret expires according to configured retention policy.'

      if (this.selectedFormat === 'json') {
        return JSON.stringify(
          {
            decryption_key: this.securePassword,
            expiration: this.isoExpiration,
            header: `DECRYPTION KEY TRANSMISSION [${this.secretId}]`,
            instructions:
							'Paste this key when prompted after opening your secret link.',
            secret_id: this.secretId,
            type: 'dual_channel_decryption_key',
          },
          null,
          2,
        )
      }

      if (this.selectedFormat === 'html') {
        const safeID = escapeHTML(this.secretId)
        const safeNote = escapeHTML(expNote)
        const safeKey = escapeHTML(this.securePassword)
        return `<div style="font-family: Arial, sans-serif; border: 1px solid #ffc107; border-radius: 6px; padding: 15px; background-color: #fff3cd;">
  <h3 style="color: #664d03; margin-top: 0;">DECRYPTION KEY TRANSMISSION (PART 2 OF 2) [${safeID}]</h3>
  <div style="background-color: #fff8e1; border-left: 4px solid #ffc107; padding: 8px; margin: 10px 0; font-size: 13px;">
    <strong>NOTE:</strong> ${safeNote}
  </div>
  <p>Here is your decryption key for the secret link sent via email:</p>
  <div style="background: #ffffff; border: 1px solid #ffe69c; padding: 10px; font-family: monospace; font-size: 14px; margin: 10px 0;">
    <strong>DECRYPTION KEY:</strong><br>${safeKey}
  </div>
  <p style="font-size: 12px; color: #664d03;">INSTRUCTIONS: Paste this key when prompted after opening your secret link.</p>
</div>`
      }

      if (this.selectedFormat === 'md') {
        return `### DECRYPTION KEY TRANSMISSION (PART 2 OF 2) [${this.secretId}]\n\n> [!WARNING]\n> ${expNote}\n\nHere is your decryption key for the secret link sent via email:\n\n> **DECRYPTION KEY:**\n> \`${this.securePassword}\` \n\n**INSTRUCTIONS:** Paste this key when prompted after opening your secret link.`
      }

      // Plain Text Default
      return `===================================================================\n      DECRYPTION KEY TRANSMISSION (PART 2 OF 2) [${this.secretId}]\n===================================================================\n\nNOTE: ${expNote}\n\nHere is your decryption key for the secret link sent via email:\n\n-------------------------------------------------------------------\nDECRYPTION KEY:\n${this.securePassword}\n-------------------------------------------------------------------\n\nINSTRUCTIONS:\nPaste this key when prompted after opening your secret link.\n\n===================================================================`
    },

    dualLinkTemplate(): string {
      const expNote = this.burnTime
        ? `Secret expires on ${this.burnTime}.`
        : 'Secret expires according to configured retention policy.'

      if (this.selectedFormat === 'json') {
        const obj: Record<string, unknown> = {
          burn_on_read: true,
          decryption_key_channel: 'separate_channel_required',
          expiration: this.isoExpiration,
          header: `DUAL-CHANNEL SECRET TRANSMISSION [${this.secretId}]`,
          secret_id: this.secretId,
          short_url: this.shortUrl,
          type: 'dual_channel_secret_link',
        }
        return JSON.stringify(obj, null, 2)
      }

      if (this.selectedFormat === 'html') {
        const safeID = escapeHTML(this.secretId)
        const safeNote = escapeHTML(expNote)
        const safeHref = escapeHTML(sanitizeURL(this.shortUrl))
        const safeLabel = escapeHTML(this.shortUrl)
        return `<div style="font-family: Arial, sans-serif; border: 1px solid #198754; border-radius: 6px; padding: 15px; background-color: #ffffff;">
  <h3 style="color: #0f5132; margin-top: 0;">DUAL-CHANNEL SECRET TRANSMISSION (PART 1 OF 2) [${safeID}]</h3>
  <div style="background-color: #e8f5e9; border-left: 4px solid #198754; padding: 8px; margin: 10px 0; font-size: 13px;">
    <strong>NOTE:</strong> ${safeNote}
  </div>
  <p>A secure, encrypted one-time secret has been created for you. For enhanced security, the decryption key is delivered via a separate channel (SMS, Slack, or Teams).</p>
  <div style="background-color: #f8f9fa; border-left: 4px solid #198754; padding: 10px; margin: 10px 0; word-break: break-all;">
    <strong>SECRET LINK (Without Decryption Key):</strong><br>
    <a href="${safeHref}" style="color: #0d6efd;">${safeLabel}</a>
  </div>
  <p style="font-size: 13px; color: #6c757d;">
    <strong>INSTRUCTIONS:</strong><br>
    1. Obtain the Decryption Key from your second communication channel.<br>
    2. Accessing the link burns (deletes) the secret permanently.
  </p>
</div>`
      }

      if (this.selectedFormat === 'md') {
        return `### DUAL-CHANNEL SECRET TRANSMISSION (PART 1 OF 2) [${this.secretId}]\n\n> [!WARNING]\n> ${expNote}\n\nA secure, encrypted one-time secret has been created for you.\nFor enhanced security, the decryption key is delivered via a separate channel (SMS, Slack, or Teams).\n\n> **SECRET LINK (Without Decryption Key):**\n> ${this.shortUrl}\n\n**INSTRUCTIONS:**\n1. Obtain the Decryption Key from your second communication channel.\n2. Accessing the link burns (deletes) the secret permanently.`
      }

      // Plain Text Default
      return `===================================================================\n      DUAL-CHANNEL SECRET TRANSMISSION (PART 1 OF 2) [${this.secretId}]\n===================================================================\n\nNOTE: ${expNote}\n\nA secure, encrypted one-time secret has been created for you.\nFor enhanced security, the decryption key is delivered via a \nseparate channel (SMS, Slack, or Teams).\n\n-------------------------------------------------------------------\nSECRET LINK (Without Decryption Key):\n${this.shortUrl}\n-------------------------------------------------------------------\n\nINSTRUCTIONS:\n1. Obtain the Decryption Key from your second communication channel.\n2. Accessing the link burns (deletes) the secret permanently.\n\n===================================================================`
    },

    formatLabel(): string {
      switch (this.selectedFormat) {
      case 'json':
        return 'JSON Payload'
      case 'html':
        return 'HTML Email Box'
      case 'md':
        return 'Markdown'
      default:
        return 'Plain Text / ASCII'
      }
    },

    fullLinkTemplate(): string {
      const expNote = this.burnTime
        ? `Secret expires on ${this.burnTime}.`
        : 'Secret expires according to configured retention policy.'

      if (this.selectedFormat === 'json') {
        const obj: Record<string, unknown> = {
          burn_on_read: true,
          expiration: this.isoExpiration,
          header: `CONFIDENTIAL ONE-TIME SECRET [${this.secretId}]`,
          instructions:
						'Accessing this URL decrypts the payload and PERMANENTLY BURNS (deletes) the secret from the server.',

          secret_id: this.secretId,
          secret_url: this.secretUrl,
          type: 'one_time_secret',
        }
        return JSON.stringify(obj, null, 2)
      }

      if (this.selectedFormat === 'html') {
        const safeID = escapeHTML(this.secretId)
        const safeNote = escapeHTML(expNote)
        const safeHref = escapeHTML(sanitizeURL(this.secretUrl))
        const safeLabel = escapeHTML(this.secretUrl)
        return `<div style="font-family: Arial, sans-serif; border: 1px solid #198754; border-radius: 6px; padding: 15px; background-color: #ffffff;">
  <h3 style="color: #0f5132; margin-top: 0;">CONFIDENTIAL ONE-TIME SECRET [${safeID}]</h3>
  <div style="background-color: #e8f5e9; border-left: 4px solid #198754; padding: 8px; margin: 10px 0; font-size: 13px;">
    <strong>NOTE:</strong> ${safeNote}
  </div>
  <p>A secure, encrypted one-time secret has been generated for you.</p>
  <div style="background-color: #f8f9fa; border-left: 4px solid #198754; padding: 10px; margin: 10px 0; word-break: break-all;">
    <strong>SECRET URL:</strong><br>
    <a href="${safeHref}" style="color: #0d6efd;">${safeLabel}</a>
  </div>
  <p style="font-size: 13px; color: #6c757d;">
    <strong>IMPORTANT INSTRUCTIONS:</strong><br>
    1. Accessing this URL decrypts the payload and <strong>PERMANENTLY BURNS (deletes)</strong> the secret.<br>
    2. Please copy or store the content immediately upon opening.
  </p>
</div>`
      }

      if (this.selectedFormat === 'md') {
        return `### CONFIDENTIAL ONE-TIME SECRET [${this.secretId}]\n\n> [!WARNING]\n> ${expNote}\n\nA secure, encrypted one-time secret has been generated for you.\n\n> **SECRET URL:**\n> ${this.secretUrl}\n\n**IMPORTANT INSTRUCTIONS:**\n1. Accessing this URL decrypts the payload and **PERMANENTLY BURNS (deletes)** the secret from the server.\n2. Please copy or store the content immediately upon opening.`
      }

      // Plain Text Default
      return `===================================================================\n             CONFIDENTIAL ONE-TIME SECRET [${this.secretId}]\n===================================================================\n\nNOTE: ${expNote}\n\nA secure, encrypted one-time secret has been generated for you.\n\n-------------------------------------------------------------------\nSECRET URL:\n${this.secretUrl}\n-------------------------------------------------------------------\n\nIMPORTANT INSTRUCTIONS:\n1. Accessing this URL decrypts the payload and PERMANENTLY BURNS\n   (deletes) the secret from the server.\n2. Please copy or store the content immediately upon opening.\n\n===================================================================`
    },

    isoExpiration(): string {
      if (this.expiresAt) {
        return this.expiresAt.toISOString()
      }
      if (this.burnTime) {
        return this.burnTime
      }
      return 'Configured retention policy'
    },

    mailtoAllowedOnTab(): boolean {
      return this.activeTab === 'full-link' || this.activeTab === 'dual-link'
    },

    mailtoMeta(): { href: string; plainText: string; tooLong: boolean } {
      const subject = `Confidential One-Time Secret [${this.secretId}]`
      const raw = this.currentTab?.content || this.fullLinkTemplate
      const plainText = this.selectedFormat === 'html'
        ? this.stripHTMLToPlainText(raw)
        : raw
      const href = `mailto:?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(plainText)}`
      return {
        href,
        plainText,
        tooLong: href.length > 1800,
      }
    },

    resolvedSecretId(): string {
      return this.secretIdProp || extractSecretIdFromURL(this.shortUrl || this.secretUrl)
    },

    secretId(): string {
      const match = this.secretUrl.match(/#([a-f0-9-]+)/i)
      return match ? match[1].substring(0, 8) : 'ID'
    },

    serverEmailAvailable(): boolean {
      return canUseServerEmail(this.authState)
    },
  },

  data() {
    return {
      activeTab: 'full-link',
      copyRichSuccess: false,
      copyRichTimeout: null as number | null,
      mailtoFallbackNotice: '',
      modalEmailError: false,
      modalEmailFeedback: '',
      modalEmailSending: false,
      modalRecipientEmail: '',
      selectedFormat: 'text', // "text", "html", "md", "json"
      showHTMLCode: false,
      showModal: false,
    }
  },

  methods: {
    async copyFormattedHTML(templateText: string): Promise<void> {
      let success = false

      const plainText = this.stripHTMLToPlainText(templateText)

      try {
        const htmlBlob = new Blob([templateText], { type: 'text/html' })
        const textBlob = new Blob([plainText], { type: 'text/plain' })
        await navigator.clipboard.write([
          new ClipboardItem({
            'text/html': htmlBlob,
            'text/plain': textBlob,
          }),
        ])
        success = true
      } catch {
        try {
          await navigator.clipboard.writeText(plainText)
          success = true
        } catch {
          // copy failed
        }
      }

      if (success) {
        this.copyRichSuccess = true
        if (this.copyRichTimeout) {
          window.clearTimeout(this.copyRichTimeout)
        }
        this.copyRichTimeout = window.setTimeout(() => {
          this.copyRichSuccess = false
        }, 2500)
      }
    },

    async copyOversizedMailtoFallback(): Promise<void> {
      const text = this.mailtoMeta.plainText
      try {
        await navigator.clipboard.writeText(text)
        this.mailtoFallbackNotice = 'Message exceeds the 1,800-character mailto link limit — full text copied to clipboard so your secret link is not truncated.'
      } catch {
        this.mailtoFallbackNotice = 'Message exceeds the 1,800-character mailto link limit — please use the Copy button to avoid truncating your secret link.'
      }
    },

    sanitizePreviewHTML(html: string): string {
      return DOMPurify.sanitize(html || '')
    },

    async sendModalChannelOneEmail(): Promise<void> {
      const targetEmail = this.modalRecipientEmail
      if (!targetEmail || this.modalEmailSending) {
        return
      }
      this.modalEmailSending = true
      this.modalEmailFeedback = ''
      this.modalEmailError = false
      const result = await sendChannelOneServerEmail({
        expiresAt: this.expiresAt,
        notifyToken: this.notifyToken,
        recipientEmail: targetEmail,
        secretId: this.resolvedSecretId,
      })
      this.modalEmailSending = false
      if (!result.ok) {
        this.modalEmailError = true
        this.modalEmailFeedback = result.error || 'Failed to dispatch Channel-1 notification email'
        return
      }
      this.modalEmailFeedback = `Channel-1 link emailed to ${targetEmail} (key excluded) — share Channel-2 Key separately.`
      this.modalRecipientEmail = ''
    },

    stripHTMLToPlainText(html: string): string {
      return html
        .replace(/<br\s*\/?>/gi, '\n')
        .replace(/<\/(p|div|h[1-6]|li|tr)>/gi, '\n')
        .replace(/<[^>]*>/g, '')
        .replace(/&nbsp;/g, ' ')
        .replace(/&amp;/g, '&')
        .replace(/&lt;/g, '<')
        .replace(/&gt;/g, '>')
        .replace(/\n\s*\n+/g, '\n\n')
        .trim()
    },
  },

  name: 'AppMessageModalButton',

  props: {
    burnTime: {
      default: '',
      type: String,
    },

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

    secretIdProp: {
      default: '',
      required: false,
      type: String,
    },

    secretUrl: {
      required: true,
      type: String,
    },

    securePassword: {
      required: true,
      type: String,
    },

    shortUrl: {
      required: true,
      type: String,
    },
  },
})
</script>
