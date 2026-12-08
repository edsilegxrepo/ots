<template>
  <div :class="burned ? 'card border-danger-subtle shadow-sm mb-3' : 'card border-primary-subtle mb-3'">
    <div :class="burned ? 'card-header bg-danger-subtle text-danger-emphasis d-flex justify-content-between align-items-center py-2 fw-bold' : 'card-header bg-primary-subtle d-flex justify-content-between align-items-center'">
      <div class="d-flex align-items-center">
        <!-- Safe: Trusted internal translation string from i18n.yaml -->
        <!-- eslint-disable vue/no-v-html -->
        <!-- nosemgrep: javascript.vue.security.audit.xss.templates.avoid-v-html.avoid-v-html -->
        <span
          v-if="!burned"
          v-html="$t('title-reading-secret')"
        />
        <!-- eslint-enable vue/no-v-html -->
        <span
          v-else
          class="d-flex align-items-center"
        >
          <i class="fas fa-fire me-2 text-danger" /> Secret Permanently Burned
        </span>
        <span
          v-if="senderNote && !burned"
          class="badge bg-primary-subtle text-primary border border-primary-subtle px-2 py-1 ms-2"
        >
          <i class="fas fa-envelope me-1" />
          {{ $t('text-message-received') }}
        </span>
      </div>
      <div
        v-if="(secret !== null || files.length > 0 || senderNote) && !burned"
        class="d-flex gap-2"
      >
        <button
          class="btn btn-sm btn-outline-primary shadow-sm"
          :disabled="isGeneratingBundle"
          @click="downloadBundle"
        >
          <i :class="isGeneratingBundle ? 'fas fa-spinner fa-spin me-1' : 'fas fa-file-archive me-1'" />
          {{ isGeneratingBundle ? $t('btn-downloading-bundle') : $t('btn-download-bundle') }}
        </button>
      </div>
    </div>
    <app-burned-display v-if="burned" />
    <div
      v-else
      class="card-body"
    >
      <template v-if="secret === null && files.length === 0 && !senderNote">
        <!-- Safe: Trusted internal translation string from i18n.yaml -->
        <!-- eslint-disable vue/no-v-html -->
        <!-- nosemgrep: javascript.vue.security.audit.xss.templates.avoid-v-html.avoid-v-html -->
        <p v-html="$t('text-pre-reveal-hint')" />
        <!-- eslint-enable vue/no-v-html -->
        <div
          v-if="!securePassword || forceManualKeyEntry"
          class="mb-3"
        >
          <label
            for="decryptionKeyInput"
            class="form-label"
          >Enter Decryption Key:</label>
          <div class="input-group">
            <input
              id="decryptionKeyInput"
              v-model="inputPassword"
              :type="showDecryptionKey ? 'text' : 'password'"
              class="form-control font-monospace"
              placeholder="Paste or enter decryption key..."
              @keyup.enter="!secretLoading && inputPassword && requestSecret()"
            >
            <button
              type="button"
              class="btn btn-outline-secondary"
              :title="showDecryptionKey ? 'Hide decryption key' : 'Show decryption key'"
              @click="showDecryptionKey = !showDecryptionKey"
            >
              <i :class="showDecryptionKey ? 'fas fa-eye-slash' : 'fas fa-eye'" />
            </button>
          </div>
        </div>
        <button
          class="btn btn-success"
          :disabled="secretLoading || ((!securePassword || forceManualKeyEntry) && !inputPassword)"
          @click="requestSecret"
        >
          <template v-if="!secretLoading">
            {{ $t('btn-reveal-secret') }}
          </template>
          <template v-else>
            <i class="fa-solid fa-spinner fa-spin-pulse" />
            {{ $t('btn-reveal-secret-processing') }}
          </template>
        </button>
      </template>
      <template v-else>
        <!-- Sender Note Display Container -->
        <div
          v-if="senderNote"
          class="card border-info-subtle mb-3 shadow-sm"
        >
          <div class="card-header bg-info-subtle d-flex justify-content-between align-items-center py-2">
            <span class="fw-semibold text-info-emphasis">
              <i class="fas fa-envelope-open-text me-1" /> {{ $t('text-message-title') }}
            </span>
            <div class="d-flex align-items-center gap-2">
              <span class="badge bg-info-subtle text-info-emphasis border border-info-subtle rounded-pill px-3 py-2 font-monospace">{{ senderMessageFormat }}</span>
              <button
                v-if="senderMessageFormat === 'html' || senderMessageFormat === 'md'"
                type="button"
                class="btn btn-sm btn-outline-info shadow-sm py-0 px-2"
                style="font-size: 0.75rem;"
                @click="showRawNote = !showRawNote"
              >
                <i :class="showRawNote ? 'fas fa-eye me-1' : 'fas fa-code me-1'" />
                {{ showRawNote ? 'Rendered View' : 'Raw Source' }}
              </button>
              <app-clipboard-button
                :content="senderNote"
                :title="$t('tooltip-copy-note')"
              />
            </div>
          </div>
          <div class="card-body p-3">
            <!-- Raw Source Mode -->
            <pre
              v-if="showRawNote"
              class="mb-0 font-monospace text-wrap bg-body-tertiary text-body p-3 rounded border"
            >{{ senderNote }}</pre>

            <!-- Plain Text Format -->
            <pre
              v-else-if="senderMessageFormat === 'text'"
              class="mb-0 font-monospace text-wrap bg-body-tertiary text-body p-3 rounded border"
            >{{ senderNote }}</pre>

            <!-- JSON Format -->
            <pre
              v-else-if="senderMessageFormat === 'json'"
              class="mb-0 font-monospace text-wrap bg-body-tertiary text-body p-3 rounded border"
            >{{ formattedJSONMessage }}</pre>

            <!-- Markdown / HTML Format (Safe: sanitized with DOMPurify inside renderedFormattedMessage) -->
            <!-- eslint-disable vue/no-v-html -->
            <!-- nosemgrep: javascript.vue.security.audit.xss.templates.avoid-v-html.avoid-v-html -->
            <div
              v-else
              class="formatted-note-content p-2"
              v-html="renderedFormattedMessage"
            />
            <!-- eslint-enable vue/no-v-html -->
          </div>
        </div>

        <div
          v-if="secret"
          class="input-group mb-3"
        >
          <grow-area
            class="form-control"
            readonly
            :model-value="secret"
            :rows="4"
          />
          <div class="d-flex align-items-start p-0">
            <div
              class="btn-group-vertical"
              role="group"
            >
              <app-clipboard-button
                :content="secret"
                :title="$t('tooltip-copy-secret-content')"
              />
              <a
                class="btn btn-secondary"
                :href="secretContentBlobURL || ''"
                :download="secretDownloadFilename"
                :title="$t('tooltip-download-as-file')"
              >
                <i class="fas fa-fw fa-download" />
              </a>
              <app-qr-button :qr-content="secret" />
            </div>
          </div>
        </div>
        <template v-if="files.length > 0">
          <!-- Safe: Trusted internal translation string from i18n.yaml -->
          <!-- eslint-disable vue/no-v-html -->
          <!-- nosemgrep: javascript.vue.security.audit.xss.templates.avoid-v-html.avoid-v-html -->
          <p v-html="$t('text-attached-files')" />
          <!-- eslint-enable vue/no-v-html -->
          <FilesDisplay :files="files" />
        </template>
        <div
          v-if="readsRemaining > 0"
          class="alert alert-info mt-3 shadow-sm d-flex justify-content-between align-items-center"
          role="alert"
        >
          <div class="d-flex align-items-center">
            <i class="fas fa-circle-info me-2" />
            <span>{{ $t('text-reads-remaining-info', { count: readsRemaining }) }}</span>
          </div>
          <button
            type="button"
            class="btn btn-sm btn-outline-danger shadow-sm ms-3"
            :disabled="isBurning"
            title="Immediately burn and delete this secret from server memory"
            @click="showBurnModal = true"
          >
            <i class="fas fa-fire me-1" />
            Burn Secret
          </button>
        </div>

        <!-- Burn Confirmation Modal Popup (Receiver) -->
        <app-burn-modal
          :show="showBurnModal"
          :secret-id="secretId"
          :reads-remaining="readsRemaining"
          :is-burning="isBurning"
          @close="showBurnModal = false"
          @confirm="confirmBurnSecret"
        />
        <!-- Burn Alert Warning Banner at Bottom -->
        <div
          v-if="readsRemaining === 0"
          class="alert alert-warning border-warning-subtle shadow-sm mt-3 mb-0 d-flex align-items-center"
          role="alert"
        >
          <i class="fas fa-fire fa-2x text-warning me-3" />
          <div>
            <h6 class="fw-bold text-warning-emphasis mb-1">
              Secret Permanently Deleted
            </h6>
            <span class="small text-secondary">
              This secret has been permanently purged from server memory. Copy or save your content now before closing this tab.
            </span>
          </div>
        </div>
      </template>
    </div>
  </div>
</template>

<script lang="ts">
import { escapeHTML, sanitizeArchiveFilename } from '../helpers'
import appBurnedDisplay from './burned-display.vue'
import appBurnModal from './burn-modal.vue'
import appClipboardButton from './clipboard-button.vue'
import appCrypto from '../crypto.ts'
import appQrButton from './qr-button.vue'
import { defineComponent } from 'vue'
import DOMPurify from 'dompurify'
import FilesDisplay from './fileDisplay.vue'
import GrowArea from './growarea.vue'
import JSZip from 'jszip'
import OTSMeta from '../ots-meta'

DOMPurify.addHook('afterSanitizeAttributes', node => {
  if ('target' in node && node.getAttribute('target') === '_blank') {
    node.setAttribute('rel', 'noopener noreferrer')
  }
})

interface FileEntry {
	buffer?: ArrayBuffer;
	id: string;
	name: string;
	size: number;
	type: string;
	url: string;
}

export default defineComponent({
  components: { FilesDisplay, GrowArea, appBurnModal, appBurnedDisplay, appClipboardButton, appQrButton },

  computed: {
    formattedJSONMessage(): string {
      if (!this.senderNote) {
        return ''
      }
      try {
        const parsed = JSON.parse(this.senderNote)
        return JSON.stringify(parsed, null, 2)
      } catch {
        return this.senderNote
      }
    },

    renderedFormattedMessage(): string {
      if (!this.senderNote) {
        return ''
      }

      const purifyOptions = {
        ADD_ATTR: ['target'],
        ALLOWED_ATTR: ['href', 'title', 'target', 'rel', 'class'],
        ALLOWED_TAGS: [
          'div', 'span', 'p', 'strong', 'b', 'em', 'i', 'u', 'code', 'pre',
          'ul', 'ol', 'li', 'br', 'hr', 'a', 'table', 'thead', 'tbody', 'tr',
          'th', 'td', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'blockquote',
        ],

        ALLOW_DATA_ATTR: false,
        FORBID_ATTR: ['style', 'onerror', 'onload', 'onclick', 'onmouseover'],
        FORBID_TAGS: [
          'script', 'style', 'iframe', 'object', 'embed', 'form', 'input',
          'button', 'select', 'option', 'meta', 'link', 'base', 'svg', 'math',
        ],
      }

      if (this.senderMessageFormat === 'md') {
        const convertedMD = escapeHTML(this.senderNote)
          .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
          .replace(/\*(.*?)\*/g, '<em>$1</em>')
          .replace(/`(.*?)`/g, '<code class=\'bg-body-tertiary px-1 rounded\'>$1</code>')
          .replace(/\n/g, '<br>')
        return DOMPurify.sanitize(convertedMD, purifyOptions)
      }

      if (this.senderMessageFormat === 'html') {
        return DOMPurify.sanitize(this.senderNote, purifyOptions)
      }

      return DOMPurify.sanitize(this.senderNote.replace(/\n/g, '<br>'), purifyOptions)
    },

    secretDownloadFilename(): string {
      const prefix = this.secretId ? this.secretId.substring(0, 8) : 'payload'
      return `secret-${prefix}.txt`
    },
  },

  data() {
    return {
      burned: false,
      fetchedCiphertext: null as null | Uint8Array,
      files: [] as FileEntry[],
      forceManualKeyEntry: false,
      inputPassword: '',
      isBurning: false,
      isGeneratingBundle: false,
      popover: null,
      readsRemaining: 0,
      secret: null as null | string,
      secretContentBlobURL: null as null | string,
      secretLoading: false,
      senderMessageFormat: 'text',
      senderNote: '',
      showBurnModal: false,
      showDecryptionKey: false,
      showRawNote: false,
    }
  },

  emits: ['error'],

  methods: {
    clearSensitiveState(): void {
      this.revokeAllBlobURLs()
      this.zeroFetchedCiphertext()
      for (const f of this.files) {
        if (f.buffer) {
          new Uint8Array(f.buffer).fill(0)
        }
      }
      this.inputPassword = ''
      this.forceManualKeyEntry = false
      this.secret = null
      this.senderNote = ''
      this.files = []
    },

    async computeSHA256(data: ArrayBuffer | ArrayBufferView): Promise<string> {
      if (!window.crypto || !window.crypto.subtle) {
        throw new Error('Web Crypto API is unavailable in this browser context')
      }
      const hashBuffer = await window.crypto.subtle.digest('SHA-256', data as unknown as ArrayBuffer)
      const bytes = new Uint8Array(hashBuffer)
      let hex = ''
      for (let i = 0; i < bytes.length; i++) {
        hex += bytes[i].toString(16).padStart(2, '0')
      }
      return hex
    },

    confirmBurnSecret(): void {
      if (this.isBurning || !this.secretId) {
        return
      }
      this.isBurning = true

      fetch(`/api/burn/${this.secretId}`, { method: 'POST' })
        .then(resp => {
          if (!resp.ok) {
            throw new Error(`HTTP ${resp.status}`)
          }
          return resp.json()
        })
        .then(data => {
          if (data && data.success) {
            this.clearSensitiveState()
            this.readsRemaining = 0
            this.showBurnModal = false
            this.burned = true
            return
          }
          this.$emit('error', this.$t('alert-something-went-wrong'))
        })
        .catch(err => {
          console.error('Failed to burn secret:', err)
          this.$emit('error', this.$t('alert-something-went-wrong'))
        })
        .finally(() => {
          this.isBurning = false
        })
    },

    async decryptAndDisplay(ciphertext: Uint8Array, keyToUse: string): Promise<void> {
      const decrypted = await appCrypto.decBytes(ciphertext, keyToUse)
      const meta = OTSMeta.fromBytes(decrypted)
      const fileEntries = await Promise.all(meta.files.map(async file => {
        const ab = await file.arrayBuffer()
        const blobURL = window.URL.createObjectURL(new Blob([ab], { type: file.type }))
        return {
          buffer: ab,
          id: window.crypto.randomUUID(),
          name: file.name,
          size: ab.byteLength,
          type: file.type,
          url: blobURL,
        }
      }))

      this.secret = meta.secret
      this.senderNote = meta.message
      this.senderMessageFormat = meta.messageFormat || 'text'
      this.files = fileEntries
      this.zeroFetchedCiphertext()
      this.inputPassword = ''
      this.forceManualKeyEntry = false
      window.history.replaceState({}, '', window.location.href.split('#')[0])
    },

    async downloadBundle(): Promise<void> {
      if (this.isGeneratingBundle) {
        return
      }
      this.isGeneratingBundle = true

      try {
        const zip = new JSZip()
        const itemsToHash: { bytes: Uint8Array; name: string }[] = []

        // 1. Prepare secret text
        if (this.secret) {
          itemsToHash.push({
            bytes: new TextEncoder().encode(this.secret),
            name: 'secret.txt',
          })
        }

        // 2. Prepare sender context note (if present)
        if (this.senderNote) {
          let noteFilename = 'note.txt'
          if (this.senderMessageFormat === 'md') {
            noteFilename = 'note.md'
          } else if (this.senderMessageFormat === 'html') {
            noteFilename = 'note.html'
          } else if (this.senderMessageFormat === 'json') {
            noteFilename = 'note.json'
          }
          itemsToHash.push({
            bytes: new TextEncoder().encode(this.senderNote),
            name: noteFilename,
          })
        }

        // 2. Prepare attached files with Zip Slip path sanitization
        const usedNames = new Set<string>(itemsToHash.map(i => i.name))
        for (const [idx, f] of this.files.entries()) {
          let buf = f.buffer
          if (!buf && f.url) {
            buf = await fetch(f.url).then(res => res.arrayBuffer())
          }
          if (buf) {
            itemsToHash.push({
              bytes: new Uint8Array(buf),
              name: sanitizeArchiveFilename(f.name, idx, usedNames),
            })
          }
        }

        // 3. Compute hardware SHA-256 hashes IN PARALLEL via Web Crypto API
        const hashResults = await Promise.all(itemsToHash.map(async item => {
          const hash = await this.computeSHA256(item.bytes)
          return `${hash}  ${item.name}`
        }))

        // 4. Add items to ZIP container with zero-copy STORE compression
        itemsToHash.forEach(item => {
          zip.file(item.name, item.bytes, { compression: 'STORE' })
        })

        // 5. Add SHA256SUMS manifest file
        zip.file('SHA256SUMS', `${hashResults.join('\n')}\n`)

        // 6. Asynchronously generate ZIP Blob
        const zipBlob = await zip.generateAsync({ type: 'blob' })

        // Yield to event loop to allow Chrome disk stream to flush instantly
        await new Promise<void>(resolve => {
          setTimeout(() => resolve(), 0)
        })

        const blobUrl = window.URL.createObjectURL(zipBlob)
        const link = document.createElement('a')
        const prefix = this.secretId ? this.secretId.substring(0, 8) : 'bundle'
        link.href = blobUrl
        link.download = `secret-bundle-${prefix}.zip`
        document.body.appendChild(link)
        link.click()
        document.body.removeChild(link)

        // Revoke blob object URL after 3s to finalize browser download bar
        setTimeout(() => {
          window.URL.revokeObjectURL(blobUrl)
        }, 3000)
      } catch (err) {
        console.error('Failed to generate zip bundle:', err)
      } finally {
        this.isGeneratingBundle = false
      }
    },

    // requestSecret requests the encrypted secret from the backend (or retries locally if already fetched)
    async requestSecret(): Promise<void> {
      this.secretLoading = true
      this.$emit('error', '')
      const keyToUse = this.forceManualKeyEntry
        ? this.inputPassword
        : this.securePassword || this.inputPassword

      try {
        if (this.fetchedCiphertext === null) {
          const resp = await fetch(`/api/get/${this.secretId}`, {
            headers: { Accept: 'application/octet-stream' },
          })
          if (resp.status === 404) {
            this.$emit('error', this.$t('alert-secret-not-found'))
            return
          }

          if (resp.status !== 200) {
            this.$emit('error', this.$t('alert-something-went-wrong'))
            return
          }

          this.readsRemaining = Number.parseInt(resp.headers.get('X-Reads-Remaining') || '0', 10) || 0
          const ciphertext = new Uint8Array(await resp.arrayBuffer())

          if (!keyToUse) {
            this.secret = new TextDecoder('utf8').decode(ciphertext)
            window.history.replaceState({}, '', window.location.href.split('#')[0])
            return
          }

          // Retain fetchedCiphertext in memory until decryption succeeds so mistyped passphrases can retry locally
          this.fetchedCiphertext = ciphertext
        }

        try {
          await this.decryptAndDisplay(this.fetchedCiphertext, keyToUse)
        } catch {
          if (this.securePassword && !this.forceManualKeyEntry) {
            this.forceManualKeyEntry = true
          }
          this.$emit('error', this.$t('alert-invalid-decryption-key'))
        }
      } catch {
        this.$emit('error', this.$t('alert-something-went-wrong'))
      } finally {
        this.secretLoading = false
      }
    },

    resetOnRouteChange(): void {
      this.clearSensitiveState()
      this.burned = false
      this.isBurning = false
      this.readsRemaining = 0
      this.showBurnModal = false
      this.showDecryptionKey = false
      this.showRawNote = false
    },

    revokeAllBlobURLs(): void {
      if (this.secretContentBlobURL) {
        window.URL.revokeObjectURL(this.secretContentBlobURL)
        this.secretContentBlobURL = null
      }
      for (const f of this.files) {
        if (f.url) {
          window.URL.revokeObjectURL(f.url)
        }
      }
    },

    zeroFetchedCiphertext(): void {
      if (this.fetchedCiphertext) {
        this.fetchedCiphertext.fill(0)
        this.fetchedCiphertext = null
      }
    },
  },

  name: 'AppSecretDisplay',

  props: {
    secretId: {
      required: true,
      type: String,
    },

    securePassword: {
      default: null,
      required: false,
      type: String,
    },
  },

  unmounted(): void {
    this.clearSensitiveState()
  },

  watch: {
    secret(to) {
      if (this.secretContentBlobURL) {
        window.URL.revokeObjectURL(this.secretContentBlobURL)
        this.secretContentBlobURL = null
      }
      if (to !== null) {
        this.secretContentBlobURL = window.URL.createObjectURL(new Blob([to], { type: 'text/plain' }))
      }
    },

    secretId(nextId, prevId) {
      if (nextId !== prevId) {
        this.resetOnRouteChange()
      }
    },

    securePassword(nextPass, prevPass) {
      if (nextPass !== prevPass) {
        this.resetOnRouteChange()
      }
    },
  },
})
</script>
