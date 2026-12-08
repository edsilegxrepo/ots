<template>
  <!-- Transient connectivity / server check error -->
  <div
    v-if="writeAccessError"
    class="card border-warning-subtle mb-3"
  >
    <div class="card-header bg-warning-subtle text-warning-emphasis fw-semibold d-flex justify-content-between align-items-center">
      <span><i class="fas fa-triangle-exclamation me-2" /> Connection Unavailable</span>
      <button
        type="button"
        class="btn btn-sm btn-outline-secondary"
        @click="checkWriteAccess"
      >
        <i class="fas fa-rotate-right me-1" /> Retry
      </button>
    </div>
    <div class="card-body">
      <p class="mb-0 text-secondary">
        Unable to verify server write availability due to a temporary network or backend error.
      </p>
    </div>
  </div>

  <!-- Initial loading check (prevents lock/form flash before /api/settings + /api/isWritable settle) -->
  <div
    v-else-if="!authState.checked || canWrite === null"
    id="otsLoadingCard"
    class="card border-secondary-subtle mb-3"
  >
    <div class="card-body py-4 text-center text-secondary">
      <i class="fa-solid fa-spinner fa-spin-pulse me-2" /> Checking instance access...
    </div>
  </div>

  <!-- Multi-auth / Authentication required lock overlays -->
  <div
    v-else-if="requiresLocalLogin || requiresOIDCLogin || requiresForwardAuth"
    class="mb-3"
  >
    <div
      v-if="requiresLocalLogin"
      id="otsAuthLockCard"
      class="card border-primary-subtle shadow-sm mb-3"
    >
      <div class="card-header bg-primary-subtle text-primary-emphasis fw-semibold d-flex align-items-center">
        <i class="fas fa-lock me-2" /> Authentication Required
      </div>
      <div class="card-body py-4 text-center">
        <p class="mb-3 text-secondary">
          Sign in with your OTS account credentials to encrypt and create one-time secrets. Zero-knowledge client-side encryption stays intact.
        </p>
        <button
          id="otsLockSignInBtn"
          type="button"
          class="btn btn-primary"
          @click="openLoginModal"
        >
          <i class="fas fa-right-to-bracket me-1" /> Sign In
        </button>
      </div>
    </div>

    <div
      v-if="requiresOIDCLogin"
      id="otsAuthOIDCCard"
      class="card border-primary-subtle shadow-sm mb-3"
    >
      <div class="card-header bg-primary-subtle text-primary-emphasis fw-semibold d-flex align-items-center">
        <i class="fas fa-id-card me-2" /> Single Sign-On Required
      </div>
      <div class="card-body py-4 text-center">
        <p class="mb-3 text-secondary">
          Sign in with your organization Identity Provider (OIDC) to encrypt and create one-time secrets. Zero-knowledge client-side encryption stays intact.
        </p>
        <a
          id="otsOIDCSignInBtn"
          class="btn btn-primary"
          href="/api/auth/oidc/login"
        >
          <i class="fas fa-right-to-bracket me-1" /> Sign In with SSO
        </a>
      </div>
    </div>

    <div
      v-if="requiresForwardAuth && !requiresLocalLogin && !requiresOIDCLogin"
      id="otsAuthForwardCard"
      class="card border-warning-subtle mb-3"
    >
      <div class="card-header bg-warning-subtle text-warning-emphasis fw-semibold d-flex align-items-center">
        <i class="fas fa-id-badge me-2" /> Single Sign-On Required
      </div>
      <div class="card-body">
        <p class="mb-0 text-secondary">
          Your identity proxy session could not be verified. Please refresh the page to re-authenticate through your SSO portal.
        </p>
      </div>
    </div>
  </div>

  <!-- RBAC Forbidden notice -->
  <div
    v-else-if="hasInsufficientPermissions"
    id="otsAuthForbiddenCard"
    class="card border-danger-subtle mb-3"
  >
    <div class="card-header bg-danger-subtle text-danger-emphasis fw-semibold d-flex justify-content-between align-items-center">
      <span><i class="fas fa-ban me-2" /> Insufficient Permissions</span>
      <button
        id="otsForbiddenRetryBtn"
        type="button"
        class="btn btn-sm btn-outline-secondary"
        @click="checkWriteAccess"
      >
        <i class="fas fa-rotate-right me-1" /> Back
      </button>
    </div>
    <div class="card-body">
      <p class="mb-0 text-secondary">
        Your account does not belong to an authorized group or feature policy limit permitted for this secret.
      </p>
    </div>
  </div>

  <!-- Creation disabled -->
  <div
    v-else-if="!showCreateForm"
    class="card border-info-subtle mb-3"
  >
    <!-- Safe: Trusted internal translation string from i18n.yaml -->
    <!-- eslint-disable vue/no-v-html -->
    <!-- nosemgrep: javascript.vue.security.audit.xss.templates.avoid-v-html.avoid-v-html -->
    <div
      class="card-header bg-info-subtle"
      v-html="$t('title-secret-create-disabled')"
    />
    <!-- nosemgrep: javascript.vue.security.audit.xss.templates.avoid-v-html.avoid-v-html -->
    <div
      class="card-body"
      v-html="$t('text-secret-create-disabled')"
    />
    <!-- eslint-enable vue/no-v-html -->
  </div>

  <!-- Creation possible -->
  <div
    v-else
    class="card border-primary-subtle mb-3"
  >
    <!-- Safe: Trusted internal translation string from i18n.yaml -->
    <div class="card-header bg-primary-subtle d-flex justify-content-between align-items-center">
      <!-- eslint-disable vue/no-v-html -->
      <!-- nosemgrep: javascript.vue.security.audit.xss.templates.avoid-v-html.avoid-v-html -->
      <span v-html="$t('title-new-secret')" />
      <!-- eslint-enable vue/no-v-html -->
      <button
        type="button"
        class="btn btn-sm shadow-sm"
        :class="senderNote ? 'btn-success' : 'btn-outline-primary'"
        @click="openMessageModal"
      >
        <i :class="senderNote ? 'fas fa-check-circle me-1' : 'fas fa-envelope-open-text me-1'" />
        {{ senderNote ? $t('btn-edit-sender-message') : $t('btn-sender-message') }}
      </button>
    </div>
    <div class="card-body">
      <!-- Safe: Custom banner HTML sanitized with DOMPurify -->
      <!-- eslint-disable vue/no-v-html -->
      <!-- nosemgrep: javascript.vue.security.audit.xss.templates.avoid-v-html.avoid-v-html -->
      <div
        v-if="sanitizedCustomBannerHTML"
        class="alert alert-info mb-3"
        v-html="sanitizedCustomBannerHTML"
      />
      <!-- eslint-enable vue/no-v-html -->
      <form
        class="row"
        @submit.prevent="createSecret"
      >
        <div class="col-12 mb-3">
          <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-1">
            <div class="d-flex align-items-center gap-2">
              <label
                for="createSecretData"
                class="form-label mb-0 fw-semibold"
              >{{ $t('label-secret-data') }}</label>
              <span
                class="badge bg-success-subtle text-success-emphasis border border-success-subtle font-monospace"
                title="End-to-end client encryption using AES-256-GCM AEAD (HKDF-SHA256)"
              >
                <i class="fas fa-lock me-1" /> AES-256-GCM
              </span>
            </div>
            <div class="d-flex align-items-center gap-2">
              <button
                type="button"
                class="btn btn-outline-secondary btn-sm py-0 px-2"
                :title="maskSecretInput ? 'Show secret input' : 'Mask secret input'"
                @click="maskSecretInput = !maskSecretInput"
              >
                <i :class="maskSecretInput ? 'fas fa-eye-slash me-1' : 'fas fa-eye me-1'" />
                {{ maskSecretInput ? 'Unmask' : 'Mask' }}
              </button>
              <span class="small text-secondary"><kbd class="bg-body-secondary text-body border px-1">Ctrl</kbd> + <kbd class="bg-body-secondary text-body border px-1">Enter</kbd> to create</span>
            </div>
          </div>
          <grow-area
            id="createSecretData"
            v-model="secret"
            class="form-control"
            :class="{ 'ots-masked-input': maskSecretInput }"
            :rows="3"
            @keydown.ctrl.enter="createSecret"
            @keydown.meta.enter="createSecret"
            @paste-file="handlePasteFile"
          />
        </div>
        <div
          v-if="!customize.disableFileAttachment"
          class="col-12 mb-3"
        >
          <div
            class="ots-dropzone p-3"
            :class="{ 'ots-dropzone-active': isDragging }"
            @dragover.prevent="isDragging = true"
            @dragleave="isDragging = false"
            @drop.prevent="handleDropFiles"
          >
            <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-2">
              <label
                for="createSecretFiles"
                class="form-label mb-0 fw-semibold"
              >
                <i class="fas fa-cloud-arrow-up me-1 text-secondary" /> {{ $t('label-secret-files') }}
              </label>
              <span
                class="small font-monospace"
                :class="maxFileSizeExceeded ? 'text-danger fw-semibold' : 'text-secondary'"
              >
                {{ bytesToHuman(fileSize) }} / {{ bytesToHuman(maxFileSize) }}
              </span>
            </div>
            <input
              id="createSecretFiles"
              ref="createSecretFiles"
              class="form-control form-control-sm"
              type="file"
              multiple
              :accept="acceptedTypesPattern"
              @change="handleSelectFiles"
            >
            <div class="form-text mt-2 mb-0 d-flex flex-wrap align-items-center gap-2">
              <span>{{ $t('text-max-filesize', { maxSize: bytesToHuman(maxFileSize) }) }}</span>
              <template v-if="supportedExtensionsList.length > 0 && supportedExtensionsList.length <= 5">
                <span class="text-muted">•</span>
                <span class="fw-semibold text-secondary">{{ $t('label-supported-extensions') }}</span>
                <span
                  v-for="ext in supportedExtensionsList"
                  :key="ext"
                  class="badge bg-secondary-subtle text-secondary-emphasis border border-secondary-subtle font-monospace"
                >
                  {{ ext }}
                </span>
              </template>
              <details
                v-else-if="supportedExtensionsList.length > 5"
                class="d-inline"
              >
                <summary class="text-secondary cursor-pointer">
                  {{ $t('label-supported-extensions') }} ({{ supportedExtensionsList.length }} types)
                </summary>
                <div class="d-flex flex-wrap gap-1 mt-1">
                  <span
                    v-for="ext in supportedExtensionsList"
                    :key="ext"
                    class="badge bg-secondary-subtle text-secondary-emphasis border border-secondary-subtle font-monospace"
                  >
                    {{ ext }}
                  </span>
                </div>
              </details>
            </div>
          </div>
          <div
            v-if="invalidFilesSelected"
            class="alert alert-danger mt-2 mb-0"
          >
            {{ $t('text-invalid-files-selected') }}
          </div>
          <div
            v-else-if="maxFileSizeExceeded"
            class="alert alert-danger mt-2 mb-0"
          >
            {{ $t('text-max-filesize-exceeded', { curSize: bytesToHuman(fileSize), maxSize: bytesToHuman(maxFileSize) }) }}
          </div>
          <div
            v-else-if="maxSecretSizeExceeded"
            class="alert alert-danger mt-2 mb-0"
          >
            {{ $t('text-max-filesize-exceeded', { curSize: bytesToHuman(estimatedPayloadSize), maxSize: bytesToHuman(customize.maxSecretSize) }) }}
          </div>
          <FilesDisplay
            v-if="attachedFiles.length > 0"
            class="mt-3"
            :can-delete="true"
            :track-download="false"
            :files="attachedFiles"
            @file-clicked="deleteFile"
          />
        </div>
        <div class="col-12">
          <div class="row align-items-center justify-content-between gy-2">
            <div class="col-12 col-md-auto">
              <button
                type="submit"
                class="btn btn-success"
                :disabled="!canCreate"
              >
                <template v-if="!createRunning">
                  {{ $t('btn-create-secret') }}
                </template>
                <template v-else>
                  <i class="fa-solid fa-spinner fa-spin-pulse" />
                  {{ $t('btn-create-secret-processing') }}
                </template>
              </button>
            </div>

            <div class="col-12 col-md-auto ms-md-auto d-flex flex-wrap align-items-center gap-3">
              <div
                v-if="customize.maxSecretReads > 0 && !customize.disableReusabilityOverride"
                class="d-flex align-items-center"
              >
                <label
                  class="col-form-label me-2 text-nowrap small fw-semibold"
                  for="createSecretReads"
                >{{ $t('label-reusability') }}</label>
                <div
                  class="btn-group btn-group-sm"
                  role="group"
                  aria-label="Reusability choices"
                >
                  <button
                    type="button"
                    class="btn shadow-sm"
                    :class="selectedReads === 1 ? 'btn-primary' : 'btn-outline-secondary'"
                    @click="selectedReads = 1"
                  >
                    1 Read
                  </button>
                  <button
                    v-for="r in Math.min(4, (customize.maxSecretReads - 1))"
                    :key="r + 1"
                    type="button"
                    class="btn shadow-sm"
                    :class="selectedReads === (r + 1) ? 'btn-primary' : 'btn-outline-secondary'"
                    @click="selectedReads = r + 1"
                  >
                    {{ r + 1 }} Reads
                  </button>
                </div>
                <input
                  v-if="customize.maxSecretReads > 5"
                  id="createSecretReads"
                  v-model.number="selectedReads"
                  type="number"
                  class="form-control form-control-sm ms-2"
                  style="width: 72px;"
                  min="1"
                  :max="customize.maxSecretReads"
                  aria-label="Custom view count"
                >
              </div>

              <div
                v-if="!customize.disableExpiryOverride"
                class="d-flex align-items-center"
              >
                <label
                  class="col-form-label me-2 text-nowrap small fw-semibold"
                  for="createSecretExpiry"
                >{{ $t('label-expiry') }}</label>
                <div
                  v-if="expiryChoices.length <= 5"
                  id="createSecretExpiry"
                  class="btn-group btn-group-sm shadow-sm flex-wrap"
                  role="group"
                  aria-label="Secret expiration selector"
                >
                  <button
                    v-for="opt in expiryChoices"
                    :key="opt.value || 'null'"
                    type="button"
                    class="btn"
                    :class="selectedExpiry === opt.value ? 'btn-primary' : 'btn-outline-secondary'"
                    @click="selectedExpiry = opt.value"
                  >
                    {{ opt.text }}
                  </button>
                </div>
                <select
                  v-else
                  id="createSecretExpiry"
                  v-model="selectedExpiry"
                  class="form-select form-select-sm shadow-sm"
                  style="min-width: 140px;"
                >
                  <option
                    v-for="opt in expiryChoices"
                    :key="opt.value || 'null'"
                    :value="opt.value"
                  >
                    {{ opt.text }}
                  </option>
                </select>
              </div>

              <div
                v-if="authState.receiptsEnabled"
                class="form-check form-switch mb-0"
              >
                <input
                  id="createWatchReceipt"
                  v-model="watchReceipt"
                  class="form-check-input"
                  type="checkbox"
                >
                <label
                  class="form-check-label small fw-semibold"
                  for="createWatchReceipt"
                >Read Receipt</label>
              </div>
            </div>
          </div>
        </div>
      </form>
    </div>
  </div>

  <!-- Sender Context Message Modal -->
  <div
    v-if="showMessageModal"
    class="modal fade show d-block"
    tabindex="-1"
    style="background-color: rgba(0, 0, 0, 0.5);"
    @click.self="closeMessageModal"
  >
    <div class="modal-dialog modal-dialog-centered modal-lg">
      <div class="modal-content shadow-lg">
        <div class="modal-header bg-primary-subtle">
          <h5 class="modal-title">
            <i class="fas fa-envelope-open-text me-2 text-primary" />
            {{ $t('title-sender-message-modal') }}
          </h5>
          <button
            type="button"
            class="btn-close"
            @click="closeMessageModal"
          />
        </div>
        <div class="modal-body">
          <!-- Format Selector Pills -->
          <div class="mb-3">
            <label class="form-label fw-bold small text-uppercase text-secondary me-3">
              {{ $t('label-message-format') }}
            </label>
            <div
              class="btn-group"
              role="group"
            >
              <button
                type="button"
                class="btn btn-sm"
                :class="draftMessageFormat === 'text' ? 'btn-primary' : 'btn-outline-secondary'"
                @click="setFormatMode('text')"
              >
                <i class="fas fa-file-alt me-1" /> Plain Text
              </button>
              <button
                type="button"
                class="btn btn-sm"
                :class="draftMessageFormat === 'md' ? 'btn-primary' : 'btn-outline-secondary'"
                @click="setFormatMode('md')"
              >
                <i class="fab fa-markdown me-1" /> Markdown
              </button>
              <button
                type="button"
                class="btn btn-sm"
                :class="draftMessageFormat === 'html' ? 'btn-primary' : 'btn-outline-secondary'"
                @click="setFormatMode('html')"
              >
                <i class="fas fa-code me-1" /> HTML
              </button>
              <button
                type="button"
                class="btn btn-sm"
                :class="draftMessageFormat === 'json' ? 'btn-primary' : 'btn-outline-secondary'"
                @click="setFormatMode('json')"
              >
                <i class="fas fa-file-code me-1" /> JSON
              </button>
            </div>
          </div>

          <!-- Note Textarea -->
          <div class="mb-2">
            <div class="d-flex justify-content-between align-items-center mb-1">
              <div class="d-flex align-items-center gap-2">
                <label
                  for="modalSenderNoteInput"
                  class="form-label mb-0"
                >
                  {{ $t('label-message-text') }}
                </label>
                <button
                  type="button"
                  class="btn btn-link btn-sm p-0 text-decoration-none small"
                  @click="insertFormatTemplate"
                >
                  <i class="fas fa-wand-magic-sparkles me-1" /> Sample Template
                </button>
              </div>
              <small
                class="fw-semibold"
                :class="{
                  'text-muted': draftSenderNote.length < 180,
                  'text-warning': draftSenderNote.length >= 180 && draftSenderNote.length < 200,
                  'text-danger': draftSenderNote.length >= 200
                }"
              >
                {{ draftSenderNote.length }} / 200
              </small>
            </div>
            <textarea
              id="modalSenderNoteInput"
              v-model="draftSenderNote"
              class="form-control font-monospace"
              rows="4"
              maxlength="200"
              placeholder="Add a context note (e.g. Ticket #402, Staging DB credentials)..."
            />
          </div>
        </div>
        <div class="modal-footer d-flex justify-content-between">
          <button
            type="button"
            class="btn btn-outline-danger btn-sm"
            @click="clearMessageModal"
          >
            <i class="fas fa-trash me-1" /> {{ $t('btn-clear-message') }}
          </button>
          <div>
            <button
              type="button"
              class="btn btn-secondary btn-sm me-2"
              @click="closeMessageModal"
            >
              Cancel
            </button>
            <button
              type="button"
              class="btn btn-primary btn-sm"
              @click="saveMessageModal"
            >
              <i class="fas fa-check me-1" /> {{ $t('btn-save-message') }}
            </button>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<script lang="ts">
import { authState, hasAuthProvider, initAuthSession, openLoginModal } from '../auth'
import { bytesToHuman, generatePassphrase } from '../helpers'
import appCrypto from '../crypto.ts'
import { defineComponent } from 'vue'
import DOMPurify from 'dompurify'
import FilesDisplay from './fileDisplay.vue'
import GrowArea from './growarea.vue'
import OTSMeta from '../ots-meta'

const defaultFormatTemplates: Record<string, string> = {
  html: '<div><strong>Ticket:</strong> #402</div>\n<div><em>Environment:</em> Staging</div>',
  json: `{\n  "ticket": "#402",\n  "environment": "staging"\n}`,
  md: '**Ticket**: #402\n**Environment**: Staging\n- *Note*: Valid for 24h',
  text: 'Ticket #402 - Staging DB Credentials',
}

const defaultExpiryChoices = [
  90 * 86400, // 90 days
  30 * 86400, // 30 days
  7 * 86400, // 7 days
  3 * 86400, // 3 days
  24 * 3600, // 1 day
  12 * 3600, // 12 hours
  4 * 3600, // 4 hours
  60 * 60, // 1 hour
  30 * 60, // 30 minutes
  5 * 60, // 5 minutes
]

/*
 * We define an internal max file-size which cannot get exceeded even
 * though the server might accept more: at around 70 MiB the base64
 * encoding broke and nothing works anymore. This might be fixed by
 * changing how the base64 implementation works (maybe use a WASM
 * object?) or switching to a browser-native implementation in case
 * that will appear somewhen in the future but for now we just "fix"
 * the issue by disallowing bigger files.
 */
const internalMaxFileSize = 64 * 1024 * 1024 // 64 MiB

export default defineComponent({
  components: { FilesDisplay, GrowArea },

  computed: {
    acceptedTypesPattern(): string {
      if (
        Array.isArray((this.customize as any).resolvedAcceptedExtensions) &&
				(this.customize as any).resolvedAcceptedExtensions.length > 0
      ) {
        return (this.customize as any).resolvedAcceptedExtensions.join(',')
      }
      return this.customize.acceptedFileTypes || ''
    },

    authState() {
      return authState
    },

    canCreate(): boolean {
      return (
        !this.createRunning &&
				(this.secret.trim().length > 0 || this.selectedFileMeta.length > 0) &&
				!this.maxFileSizeExceeded &&
				!this.maxSecretSizeExceeded &&
				!this.invalidFilesSelected
      )
    },

    customize(): any {
      return window.OTSCustomize || {}
    },

    estimatedPayloadSize(): number {
      const encoder = new TextEncoder()
      const secretBytes = encoder.encode(this.secret || '').length
      const noteBytes = this.senderNote ? encoder.encode(this.senderNote).length : 0
      const rawAttachmentBytes = this.fileSize
      const hasEnvelope = Boolean(noteBytes || this.attachedFiles.length > 0)
      // Binary OTSM2 envelope (15B header + 64B est per file name/mime/len) + 51B OTSGCM2 header/tag overhead
      const envelopeBytes = hasEnvelope
        ? 15 + noteBytes + secretBytes + this.attachedFiles.length * 64 + rawAttachmentBytes
        : secretBytes
      return envelopeBytes + 51
    },

    expiryChoices(): Record<string, string | null>[] {
      const choices: Record<string, string | null>[] = []

      if (!this.customize.disableDefaultExpiry) {
        let defaultLabel = this.$t('expire-default')
        if (window.maxSecretExpire > 0) {
          const choice = window.maxSecretExpire
          let defaultDuration: string
          if (choice >= 86400) {
            defaultDuration = this.$t(
              'expire-n-days',
              Math.round(choice / 86400),
            )
          } else if (choice >= 3600) {
            defaultDuration = this.$t(
              'expire-n-hours',
              Math.round(choice / 3600),
            )
          } else if (choice >= 60) {
            defaultDuration = this.$t(
              'expire-n-minutes',
              Math.round(choice / 60),
            )
          } else {
            defaultDuration = this.$t('expire-n-seconds', choice)
          }
          defaultLabel += ` (${defaultDuration})`
        }
        choices.push({ text: defaultLabel, value: null as string | null })
      }

      for (const choice of this.customize.expiryChoices ||
				defaultExpiryChoices) {
        if (window.maxSecretExpire > 0 && choice > window.maxSecretExpire) {
          continue
        }

        const option = { text: '', value: String(choice) }
        if (choice >= 86400) {
          option.text = this.$t('expire-n-days', Math.round(choice / 86400))
        } else if (choice >= 3600) {
          option.text = this.$t('expire-n-hours', Math.round(choice / 3600))
        } else if (choice >= 60) {
          option.text = this.$t('expire-n-minutes', Math.round(choice / 60))
        } else {
          option.text = this.$t('expire-n-seconds', choice)
        }

        choices.push(option)
      }

      return choices
    },

    hasInsufficientPermissions(): boolean {
      return this.writeDeniedStatus === 403
    },

    invalidFilesSelected(): boolean {
      if (
        !this.customize ||
				!this.customize.acceptedFileTypes ||
				this.customize.acceptedFileTypes === ''
      ) {
        // No limitation configured, no need to check
        return false
      }

      const accepted = this.customize.acceptedFileTypes.split(',')
      for (const fm of this.selectedFileMeta) {
        let isAccepted = false

        for (const a of accepted) {
          isAccepted ||= this.isAcceptedBy(fm, a)
        }

        if (!isAccepted) {
          // Well we only needed one rejected
          return true
        }
      }

      // We found no reason to reject: This is fine!
      return false
    },

    isSecureEnvironment(): boolean {
      return Boolean(window.crypto?.subtle)
    },

    maxFileSize(): number {
      const size = Number(this.customize?.maxAttachmentSizeTotal)
      return !size || size === 0
        ? internalMaxFileSize
        : Math.min(internalMaxFileSize, size)
    },

    maxFileSizeExceeded(): boolean {
      return this.fileSize > this.maxFileSize
    },

    maxSecretSizeExceeded(): boolean {
      const maxSecret = Number(this.customize?.maxSecretSize)
      return Boolean(maxSecret > 0 && this.estimatedPayloadSize > maxSecret)
    },

    requiresForwardAuth(): boolean {
      return Boolean(this.writeDeniedStatus === 401
        && this.authState.authRequired
        && !hasAuthProvider('local')
        && !hasAuthProvider('oidc')
        && !hasAuthProvider('ldap'))
    },

    requiresLocalLogin(): boolean {
      const hasPasswordProvider = hasAuthProvider('local') || hasAuthProvider('ldap')
      if (this.writeDeniedStatus === 401 && (!this.authState.authRequired || hasPasswordProvider)) {
        return !this.authState.authenticated
      }
      return Boolean(this.authState.authRequired && hasPasswordProvider && !this.authState.authenticated)
    },

    requiresOIDCLogin(): boolean {
      return Boolean(this.authState.authRequired && hasAuthProvider('oidc') && !this.authState.authenticated)
    },

    sanitizedCustomBannerHTML(): string {
      return DOMPurify.sanitize(this.customize.customBannerHTML || '')
    },

    showCreateForm(): boolean {
      const unlocked = !this.requiresLocalLogin && !this.requiresOIDCLogin && !this.requiresForwardAuth && !this.hasInsufficientPermissions
      return Boolean(this.authState.checked && this.canWrite && this.isSecureEnvironment && unlocked)
    },

    /**
		 * supportedExtensionsList resolves the array of allowed extension strings (.png, .pdf, .zip)
		 * to display in the file attachment section.
		 */
    supportedExtensionsList(): string[] {
      if (
        Array.isArray((this.customize as any).resolvedAcceptedExtensions) &&
				(this.customize as any).resolvedAcceptedExtensions.length > 0
      ) {
        return (this.customize as any).resolvedAcceptedExtensions
      }
      if (this.customize && this.customize.acceptedFileTypes) {
        return this.customize.acceptedFileTypes
          .split(',')
          .map((s: string) => s.trim())
          .filter(Boolean)
      }
      return []
    },
  },

  created(): void {
    void this.initializeCreateState()
  },

  data() {
    return {
      attachedFiles: [],
      authInitialized: false,
      canWrite: null,
      createRunning: false,
      draftMessageFormat: 'text',
      draftSenderNote: '',
      fileSize: 0,
      isDragging: false,
      maskSecretInput: false,
      secret: '',
      securePassword: null,
      selectedExpiry: null,
      selectedFileMeta: [],
      selectedReads: 1,
      senderMessageFormat: 'text',
      senderNote: '',
      showMessageModal: false,
      watchReceipt: false,
      writeAccessError: false,
      writeDeniedStatus: null as number | null,
    }
  },

  emits: ['error', 'navigate'],

  methods: {
    appendFiles(fileList: FileList | File[]): void {
      for (const file of fileList) {
        this.attachedFiles.push({
          fileObj: file,
          id: window.crypto.randomUUID(),
          name: file.name,
          size: file.size,
          type: file.type,
        })
      }
      this.updateFileMeta()
    },

    bytesToHuman,

    checkWriteAccess(): Promise<void> {
      this.writeAccessError = false
      this.writeDeniedStatus = null
      return fetch('/api/isWritable', {
        credentials: 'same-origin',
        method: 'GET',
        redirect: 'manual',
      })
        .then(resp => {
          if (resp.type === 'opaqueredirect' || resp.status === 0 || resp.status === 401) {
            this.canWrite = false
            this.writeDeniedStatus = 401
            authState.authenticated = false
            authState.isAdmin = false
            authState.user = null
            return
          }
          if (resp.status === 204 || resp.ok) {
            this.canWrite = true
            this.writeDeniedStatus = null
            return
          }
          if (resp.status === 403 || resp.status === 404 || resp.status === 405) {
            this.canWrite = false
            this.writeDeniedStatus = resp.status
            return
          }
          throw new Error(`unexpected status: ${resp.status}`)
        })
        .catch(() => {
          this.canWrite = false
          this.writeAccessError = true
          this.writeDeniedStatus = null
        })
    },

    clearMessageModal(): void {
      this.draftSenderNote = ''
    },

    clearSensitiveDraft(): void {
      this.attachedFiles = []
      this.draftSenderNote = ''
      this.fileSize = 0
      this.secret = ''
      this.securePassword = null
      this.selectedFileMeta = []
      this.senderNote = ''
      this.showMessageModal = false
    },

    closeMessageModal(): void {
      this.showMessageModal = false
    },

    // createSecret executes the secret creation after encrypting the secret
    createSecret(): void {
      if (!this.canCreate) {
        return
      }

      // Encoding large files takes a while, prevent duplicate click on "create"
      this.createRunning = true
      this.securePassword = generatePassphrase(32)

      const meta = new OTSMeta()
      meta.secret = this.secret
      if (this.senderNote) {
        meta.message = this.senderNote
        meta.messageFormat = this.senderMessageFormat
      }

      for (const f of this.attachedFiles) {
        meta.files.push(f.fileObj)
      }

      meta
        .serializeBytes()
        .then(rawMeta => appCrypto.encBytes(rawMeta, this.securePassword))
        .then(cipherBytes => {
          const params = new URLSearchParams()
          if (this.selectedExpiry !== null) {
            params.set('expire', String(this.selectedExpiry))
          }
          if (this.selectedReads > 1) {
            const cappedReads =
							this.customize.maxSecretReads > 0
							  ? Math.min(this.selectedReads, this.customize.maxSecretReads)
							  : this.selectedReads
            params.set('reads', String(cappedReads))
          }
          if (this.watchReceipt) {
            params.set('receipt', 'true')
          }
          const query = params.toString()
          const reqURL = query ? `/api/create/raw?${query}` : '/api/create/raw'

          return fetch(reqURL, {
            body: cipherBytes as unknown as Uint8Array<ArrayBuffer>,
            credentials: 'same-origin',
            headers: {
              'content-type': 'application/octet-stream',
            },
            method: 'POST',
          }).then(resp => {
            if (resp.status === 401) {
              const expiredProvider = authState.user?.provider
              this.canWrite = false
              this.writeDeniedStatus = 401
              authState.authenticated = false
              authState.isAdmin = false
              authState.user = null
              if (expiredProvider === 'oidc') {
                this.$emit('error', 'Your SSO session expired. Please sign in again via SSO.')
              } else if (!this.authState.authRequired || hasAuthProvider('local') || hasAuthProvider('ldap')) {
                openLoginModal()
              } else if (hasAuthProvider('oidc')) {
                this.$emit('error', 'Your SSO session expired. Please sign in again via SSO.')
              } else {
                this.$emit('error', 'Your single sign-on session expired. Please refresh and sign in again.')
              }
              return
            }
            if (resp.status === 403) {
              this.canWrite = false
              this.writeDeniedStatus = 403
              return
            }
            if (resp.status === 413) {
              this.$emit('error', 'Encrypted secret exceeds the server maximum secret size.')
              return
            }
            if (resp.status === 429) {
              this.$emit('error', 'Rate limit exceeded. Please wait before creating another secret.')
              return
            }
            if (resp.status === 503) {
              this.$emit('error', 'Service temporarily unavailable (audit pipeline fail-closed).')
              return
            }
            if (resp.status !== 201) {
              // Server says "no"
              this.$emit('error', this.$t('alert-something-went-wrong'))
              return
            }

            return resp.json().then(data => {
              this.$emit('navigate', {
                path: '/display-secret-url',
                query: {
                  expiresAt: data.expires_at,
                  notifyToken: data.notify_token || '',
                  receiptToken: data.receipt_token || '',
                  secretId: data.secret_id,
                  securePassword: this.securePassword,
                },
              })
            })
          })
        })
        .catch(() => {
          this.$emit('error', this.$t('alert-something-went-wrong'))
        })
        .finally(() => {
          this.createRunning = false
        })
    },

    deleteFile(fileId: string): void {
      this.attachedFiles = [...this.attachedFiles].filter(file => file.id !== fileId)
      this.updateFileMeta()
    },

    handleDropFiles(ev: DragEvent): void {
      this.isDragging = false
      if (ev.dataTransfer?.files?.length) {
        this.appendFiles(ev.dataTransfer.files)
      }
    },

    handlePasteFile(file: File): void {
      this.appendFiles([file])
    },

    handleSelectFiles(): void {
      if (this.$refs.createSecretFiles?.files) {
        this.appendFiles(this.$refs.createSecretFiles.files)
      }
      this.$refs.createSecretFiles.value = ''
    },

    async initializeCreateState(): Promise<void> {
      await initAuthSession()
      this.authInitialized = true
      await this.checkWriteAccess()
    },

    insertFormatTemplate(): void {
      if (defaultFormatTemplates[this.draftMessageFormat]) {
        this.draftSenderNote = defaultFormatTemplates[this.draftMessageFormat]
      }
    },

    isAcceptedBy(fileMeta: any, accept: string): boolean {
      const fileNameLower = (fileMeta.name || '').toLowerCase()
      if (
        Array.isArray((this.customize as any).resolvedAcceptedExtensions) &&
				(this.customize as any).resolvedAcceptedExtensions.length > 0 &&
				(this.customize as any).resolvedAcceptedExtensions.some((ext: string) => fileNameLower.endsWith(ext.toLowerCase()))
      ) {
        return true
      }

      const raw = accept.trim().toLowerCase()
      if (!raw) {
        return true
      }

      const fileTypeLower = (fileMeta.type || '').toLowerCase()
      if (raw.endsWith('/*')) {
        return fileTypeLower.startsWith(raw.slice(0, -1))
      }
      if (raw.includes('/')) {
        return fileTypeLower === raw
      }

      let ext = raw.replace(/^\*/, '').trim()
      if (!ext.startsWith('.')) {
        ext = `.${ext}`
      }
      return fileNameLower.endsWith(ext)
    },

    openLoginModal,

    openMessageModal(): void {
      this.draftSenderNote = this.senderNote
      this.draftMessageFormat = this.senderMessageFormat || 'text'
      if (!this.draftSenderNote && defaultFormatTemplates[this.draftMessageFormat]) {
        this.draftSenderNote = defaultFormatTemplates[this.draftMessageFormat]
      }
      this.showMessageModal = true
    },

    saveMessageModal(): void {
      const rawNote = this.draftSenderNote.trim().slice(0, 200)

      // Discard note if empty or matches an unmodified default template
      const isUnmodifiedTemplate = Object.values(defaultFormatTemplates).includes(rawNote)
      if (!rawNote || isUnmodifiedTemplate) {
        this.senderNote = ''
        this.showMessageModal = false
        return
      }

      if (this.draftMessageFormat === 'html' || this.draftMessageFormat === 'md') {
        this.senderNote = DOMPurify.sanitize(rawNote, {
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
        })
      } else {
        this.senderNote = rawNote
      }

      this.senderMessageFormat = this.draftMessageFormat
      this.showMessageModal = false
    },

    setFormatMode(fmt: string): void {
      const isTemplateOrEmpty =
				!this.draftSenderNote ||
				Object.values(defaultFormatTemplates).includes(this.draftSenderNote.trim())

      this.draftMessageFormat = fmt

      if (isTemplateOrEmpty && defaultFormatTemplates[fmt]) {
        this.draftSenderNote = defaultFormatTemplates[fmt]
      }
    },

    updateFileMeta(): void {
      let cumSize = 0
      for (const f of this.attachedFiles) {
        cumSize += f.size
      }

      this.fileSize = cumSize
      this.selectedFileMeta = this.attachedFiles.map(file => ({
        name: file.name,
        type: file.type,
      }))
    },
  },

  name: 'AppCreate',

  watch: {
    'authState.authenticated'(isAuthenticated: boolean): void {
      if (!this.authInitialized) {
        return
      }
      if (!isAuthenticated) {
        this.clearSensitiveDraft()
      }
      if (isAuthenticated || this.writeDeniedStatus !== 401) {
        this.writeDeniedStatus = null
        void this.checkWriteAccess()
      }
    },
  },
})
</script>
