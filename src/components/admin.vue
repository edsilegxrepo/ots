<template>
  <div class="card border-primary-subtle shadow-sm mb-3">
    <div class="card-header bg-primary-subtle text-primary-emphasis d-flex flex-wrap justify-content-between align-items-center gap-2">
      <span class="fw-bold">
        <i class="fas fa-screwdriver-wrench me-2" /> OTS Enterprise Admin Console
      </span>
      <ul
        v-if="authState.checked && authState.authenticated && authState.isAdmin"
        class="nav nav-pills card-header-pills"
      >
        <li
          v-for="tab in tabs"
          :key="tab.id"
          class="nav-item"
        >
          <button
            :id="`otsAdminTab-${tab.id}`"
            type="button"
            :class="['nav-link btn-sm py-1 px-2', { active: activeTab === tab.id }]"
            @click="switchTab(tab.id)"
          >
            {{ tab.label }}
          </button>
        </li>
      </ul>
    </div>

    <div
      v-if="!authState.checked"
      class="card-body py-4 text-center text-secondary"
    >
      <i class="fa-solid fa-spinner fa-spin-pulse me-2" /> Verifying admin session...
    </div>

    <div
      v-else-if="!authState.authenticated || !authState.isAdmin"
      id="otsAdminForbiddenCard"
      class="card-body"
    >
      <div class="alert alert-danger mb-0">
        <i class="fas fa-ban me-2" /> Administrative privileges (adminGroups) are required to access the Admin Console.
      </div>
    </div>

    <div
      v-else
      class="card-body"
    >
      <div
        v-if="statusMessage"
        :class="['alert py-2', statusIsError ? 'alert-danger' : 'alert-success']"
        role="alert"
      >
        {{ statusMessage }}
      </div>

      <!-- Stats Tab -->
      <div v-if="activeTab === 'stats'">
        <div class="d-flex justify-content-between align-items-center mb-3">
          <h6 class="mb-0 fw-semibold">
            Instance Telemetry
          </h6>
          <button
            id="otsAdminRefreshStats"
            type="button"
            class="btn btn-outline-primary btn-sm"
            :disabled="loading"
            @click="loadStats"
          >
            <i class="fas fa-rotate me-1" /> Refresh
          </button>
        </div>
        <div
          v-if="stats"
          class="row g-3"
        >
          <div class="col-6 col-md-4">
            <div class="p-3 border rounded bg-body-tertiary">
              <div class="small text-secondary">
                Storage Backend
              </div>
              <div class="fw-bold text-uppercase">
                {{ stats.storage_backend || 'unknown' }}
                <span :class="['badge ms-1', stats.storage_healthy ? 'bg-success' : 'bg-danger']">
                  {{ stats.storage_healthy ? 'Healthy' : 'Degraded' }}
                </span>
              </div>
            </div>
          </div>
          <div class="col-6 col-md-4">
            <div class="p-3 border rounded bg-body-tertiary">
              <div class="small text-secondary">
                Stored Secrets
              </div>
              <div class="fw-bold font-monospace">
                {{ stats.stored_secrets_count }}
              </div>
            </div>
          </div>
          <div class="col-6 col-md-4">
            <div class="p-3 border rounded bg-body-tertiary">
              <div class="small text-secondary">
                Storage Used (Bytes)
              </div>
              <div class="fw-bold font-monospace">
                {{ stats.storage_bytes }}
              </div>
            </div>
          </div>
          <div class="col-12">
            <div class="p-2 border rounded bg-body-tertiary small d-flex flex-wrap gap-3">
              <span><strong>Version:</strong> {{ stats.version }}</span>
              <span><strong>Uptime:</strong> {{ stats.uptime_seconds }}s</span>
              <span><strong>Rate Limit:</strong> {{ stats.rate_limit_create }}/min</span>
              <span><strong>Webhooks:</strong> {{ stats.webhooks_enabled ? 'Enabled' : 'Disabled' }}</span>
              <span><strong>SMTP:</strong> {{ stats.smtp_enabled ? 'Enabled' : 'Disabled' }}</span>
              <span><strong>Receipts:</strong> {{ stats.receipts_enabled ? 'Enabled' : 'Disabled' }}</span>
              <span><strong>Audit Log:</strong> {{ stats.audit_enabled ? 'Enabled' : 'Disabled' }}</span>
            </div>
          </div>
          <div class="col-12">
            <div class="p-3 border rounded bg-body-tertiary">
              <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-2">
                <div class="small fw-semibold">
                  <i class="fas fa-envelope-circle-check me-1" /> SMTP Relay Diagnostics
                </div>
                <span :class="['badge', stats.smtp_enabled ? 'bg-success-subtle text-success' : 'bg-secondary-subtle text-secondary-emphasis']">
                  {{ stats.smtp_enabled ? 'Configured' : 'Disabled' }}
                </span>
              </div>
              <form
                class="row g-2 align-items-center"
                @submit.prevent="testSMTPConnection"
              >
                <div class="col-sm">
                  <input
                    id="otsAdminTestSMTPRecipient"
                    v-model.trim="smtpTestRecipient"
                    class="form-control form-control-sm"
                    type="email"
                    :disabled="!stats.smtp_enabled || smtpTestLoading"
                    placeholder="Optional recipient email to also verify relay RCPT TO (leave blank for handshake probe)"
                  >
                </div>
                <div class="col-sm-auto">
                  <button
                    id="otsAdminTestSMTPBtn"
                    type="submit"
                    class="btn btn-outline-primary btn-sm"
                    :disabled="!stats.smtp_enabled || smtpTestLoading"
                  >
                    <i :class="smtpTestLoading ? 'fas fa-spinner fa-spin me-1' : 'fas fa-plug-circle-check me-1'" />
                    {{ smtpTestLoading ? 'Probing...' : 'Test SMTP Connection' }}
                  </button>
                </div>
              </form>
              <div
                v-if="smtpTestResult"
                id="otsAdminSMTPTestResult"
                class="small text-success mt-2"
              >
                Relay <code>{{ smtpTestResult.host }}:{{ smtpTestResult.port }}</code> reachable via
                <strong class="text-uppercase">{{ smtpTestResult.tls_mode }}</strong>
                ({{ smtpTestResult.authenticated ? 'AUTH verified' : 'NO-AUTH subnet relay' }}{{ smtpTestResult.test_email_sent ? '; diagnostic email delivered' : '' }}).
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- Users Tab -->
      <div v-else-if="activeTab === 'users'">
        <form
          class="row g-2 mb-3 border rounded p-3 bg-body-tertiary"
          @submit.prevent="saveUser"
        >
          <div class="col-md-3">
            <input
              v-model.trim="userForm.username"
              class="form-control form-control-sm"
              type="text"
              placeholder="Username"
              required
            >
          </div>
          <div class="col-md-2">
            <select
              v-model="userForm.provider"
              class="form-select form-select-sm"
            >
              <option value="local">
                local
              </option>
              <option value="forwardauth">
                forwardauth
              </option>
              <option value="oidc">
                oidc
              </option>
              <option value="ldap">
                ldap
              </option>
            </select>
          </div>
          <div class="col-md-3">
            <input
              v-model="userForm.password"
              class="form-control form-control-sm"
              type="password"
              :disabled="userForm.provider !== 'local'"
              :placeholder="userForm.provider === 'local' ? 'Password (required for new local)' : 'No local password for external provider'"
            >
          </div>
          <div class="col-md-2">
            <input
              v-model.trim="userForm.email"
              class="form-control form-control-sm"
              type="email"
              placeholder="Email"
            >
          </div>
          <div class="col-md-2">
            <input
              v-model.trim="userForm.groupsText"
              class="form-control form-control-sm"
              type="text"
              placeholder="Groups (comma)"
            >
          </div>
          <div class="col-12 d-flex justify-content-between align-items-center mt-2">
            <div class="form-check mb-0">
              <input
                id="otsAdminUserDisabled"
                v-model="userForm.disabled"
                class="form-check-input"
                type="checkbox"
              >
              <label
                class="form-check-label small"
                for="otsAdminUserDisabled"
              >Disabled</label>
            </div>
            <button
              id="otsAdminSaveUserBtn"
              type="submit"
              class="btn btn-primary btn-sm"
              :disabled="loading"
            >
              <i class="fas fa-user-plus me-1" /> Save User
            </button>
          </div>
        </form>

        <div class="table-responsive">
          <table class="table table-sm table-hover align-middle mb-0">
            <thead>
              <tr>
                <th>Username</th>
                <th>Provider</th>
                <th>Email</th>
                <th>Groups</th>
                <th>Status</th>
                <th class="text-end">
                  Action
                </th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="u in users"
                :key="u.username"
              >
                <td class="font-monospace">
                  {{ u.username }}
                </td>
                <td>{{ u.provider }}</td>
                <td>{{ u.email || '-' }}</td>
                <td class="small">
                  {{ Array.isArray(u.groups) && u.groups.length ? u.groups.join(', ') : '-' }}
                </td>
                <td>
                  <span :class="['badge', u.disabled ? 'bg-secondary' : 'bg-success']">
                    {{ u.disabled ? 'Disabled' : 'Active' }}
                  </span>
                </td>
                <td class="text-end">
                  <template v-if="confirmDeleteUser === u.username">
                    <button
                      type="button"
                      class="btn btn-danger btn-sm py-0 px-2 me-1"
                      :disabled="loading"
                      @click="deleteUser(u.username)"
                    >
                      Confirm
                    </button>
                    <button
                      type="button"
                      class="btn btn-outline-secondary btn-sm py-0 px-2"
                      :disabled="loading"
                      @click="confirmDeleteUser = ''"
                    >
                      Cancel
                    </button>
                  </template>
                  <button
                    v-else
                    type="button"
                    class="btn btn-outline-danger btn-sm py-0 px-2"
                    :disabled="loading"
                    @click="confirmDeleteUser = u.username"
                  >
                    Delete
                  </button>
                </td>
              </tr>
              <tr v-if="users.length === 0">
                <td
                  colspan="6"
                  class="text-center text-secondary small py-3"
                >
                  No user records returned.
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- Audit Tab -->
      <div v-else-if="activeTab === 'audit'">
        <div class="d-flex flex-wrap gap-2 mb-3">
          <input
            v-model.trim="auditEventFilter"
            class="form-control form-control-sm w-auto"
            type="text"
            placeholder="Filter event_type..."
          >
          <button
            id="otsAdminLoadAuditBtn"
            type="button"
            class="btn btn-outline-primary btn-sm"
            :disabled="loading"
            @click="loadAudit"
          >
            <i class="fas fa-magnifying-glass me-1" /> Query Tail
          </button>
        </div>
        <div class="table-responsive">
          <table class="table table-sm table-striped align-middle mb-0 small">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Event</th>
                <th>Actor</th>
                <th>Path</th>
                <th>Status</th>
                <th>Key Hash</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="ev in auditEvents"
                :key="ev.event_id + ev.timestamp"
              >
                <td class="font-monospace text-nowrap">
                  {{ ev.timestamp }}
                </td>
                <td>
                  <span class="badge bg-info-subtle text-info-emphasis">{{ ev.event_type }}</span>
                </td>
                <td>{{ ev.actor?.user || '-' }}</td>
                <td class="font-monospace">
                  {{ ev.access?.path || '-' }}
                </td>
                <td>{{ ev.access?.status_code ?? '-' }}</td>
                <td
                  class="font-monospace text-truncate"
                  style="max-width: 140px;"
                >
                  {{ ev.resource?.redis_key_hash || '-' }}
                </td>
              </tr>
              <tr v-if="auditEvents.length === 0">
                <td
                  colspan="6"
                  class="text-center text-secondary py-3"
                >
                  No matching audit entries.
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- Emergency Purge Tab -->
      <div v-else-if="activeTab === 'purge'">
        <form
          class="border rounded p-3 bg-body-tertiary"
          @submit.prevent="runPurge"
        >
          <p class="small text-secondary mb-2">
            Immediately destroy an active secret by SHA-256 <code>redis_key_hash</code> (from audit logs) or explicit <code>secret_id</code>.
          </p>
          <div class="row g-2">
            <div class="col-md-6">
              <input
                v-model.trim="purgeHash"
                class="form-control form-control-sm font-monospace"
                type="text"
                placeholder="SHA-256 redis_key_hash"
              >
            </div>
            <div class="col-md-6">
              <input
                v-model.trim="purgeSecretID"
                class="form-control form-control-sm font-monospace"
                type="text"
                placeholder="Or raw secret_id"
              >
            </div>
            <div class="col-12 text-end">
              <button
                id="otsAdminPurgeBtn"
                type="submit"
                class="btn btn-danger btn-sm"
                :disabled="loading"
              >
                <i class="fas fa-fire me-1" /> Execute Emergency Purge
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  </div>
</template>

<script lang="ts">
import { authState, initAuthSession } from '../auth'
import { defineComponent } from 'vue'

export default defineComponent({
  computed: {
    authState() {
      return authState
    },
  },

  async created(): Promise<void> {
    await initAuthSession()
    if (authState.authenticated && authState.isAdmin) {
      await this.loadStats()
    }
  },

  data() {
    return {
      activeTab: 'stats',
      auditEventFilter: '',
      auditEvents: [] as any[],
      confirmDeleteUser: '',
      loading: false,
      purgeHash: '',
      purgeSecretID: '',
      smtpTestLoading: false,
      smtpTestRecipient: '',
      smtpTestResult: null as Record<string, any> | null,
      stats: null as Record<string, any> | null,
      statusIsError: false,
      statusMessage: '',
      tabs: [
        { id: 'stats', label: 'Stats' },
        { id: 'users', label: 'Users' },
        { id: 'audit', label: 'Audit Log' },
        { id: 'purge', label: 'Emergency Purge' },
      ],

      userForm: {
        disabled: false,
        email: '',
        groupsText: '',
        password: '',
        provider: 'local',
        username: '',
      },

      users: [] as any[],
    }
  },

  methods: {
    async deleteUser(username: string): Promise<void> {
      this.confirmDeleteUser = ''
      this.loading = true
      this.statusMessage = ''
      try {
        const resp = await fetch(`/api/admin/users/${encodeURIComponent(username)}`, {
          credentials: 'same-origin',
          method: 'DELETE',
        })
        const data = await resp
          .json()
          .catch(() => ({}))
        if (!resp.ok) {
          this.handleAPIError(resp.status, data.error || 'Failed to delete user')
          return
        }
        this.setStatus(`Deleted user "${username}".`, false)
        await this.loadUsers()
      } catch {
        this.setStatus('Network error deleting user', true)
      } finally {
        this.loading = false
      }
    },

    handleAPIError(status: number, msg: string): void {
      if (status === 401) {
        authState.authenticated = false
        authState.isAdmin = false
        authState.user = null
      }
      this.setStatus(msg, true)
    },

    async loadAudit(): Promise<void> {
      this.loading = true
      this.statusMessage = ''
      try {
        const params = new URLSearchParams({ limit: '50' })
        if (this.auditEventFilter) {
          params.set('event_type', this.auditEventFilter)
        }
        const resp = await fetch(`/api/admin/audit?${params.toString()}`, { credentials: 'same-origin' })
        const data = await resp
          .json()
          .catch(() => ({}))
        if (!resp.ok) {
          this.handleAPIError(resp.status, data.error || 'Failed to query audit log')
          return
        }
        this.auditEvents = Array.isArray(data.events) ? data.events : []
      } catch {
        this.setStatus('Network error querying audit log', true)
      } finally {
        this.loading = false
      }
    },

    async loadStats(): Promise<void> {
      this.loading = true
      this.statusMessage = ''
      try {
        const resp = await fetch('/api/admin/stats', { credentials: 'same-origin' })
        const data = await resp
          .json()
          .catch(() => ({}))
        if (!resp.ok) {
          this.handleAPIError(resp.status, data.error || 'Failed to load admin stats')
          return
        }
        this.stats = data
      } catch {
        this.setStatus('Network error loading admin stats', true)
      } finally {
        this.loading = false
      }
    },

    async loadUsers(): Promise<void> {
      this.loading = true
      this.statusMessage = ''
      try {
        const resp = await fetch('/api/admin/users', { credentials: 'same-origin' })
        const data = await resp
          .json()
          .catch(() => ({}))
        if (!resp.ok) {
          this.handleAPIError(resp.status, data.error || 'Failed to load users')
          return
        }
        this.users = Array.isArray(data.users) ? data.users : []
      } catch {
        this.setStatus('Network error loading users', true)
      } finally {
        this.loading = false
      }
    },

    async runPurge(): Promise<void> {
      if (!this.purgeHash && !this.purgeSecretID) {
        this.setStatus('Provide either redis_key_hash or secret_id.', true)
        return
      }
      this.loading = true
      this.statusMessage = ''
      try {
        const resp = await fetch('/api/admin/purge', {
          body: JSON.stringify({
            redis_key_hash: this.purgeHash,
            secret_id: this.purgeSecretID,
          }),
          credentials: 'same-origin',
          headers: { 'content-type': 'application/json' },
          method: 'POST',
        })
        const data = await resp
          .json()
          .catch(() => ({}))
        if (!resp.ok) {
          this.handleAPIError(resp.status, data.error || 'Emergency purge failed')
          return
        }
        this.setStatus(`Secret purged cleanly (hash: ${data.redis_key_hash}).`, false)
        this.purgeHash = ''
        this.purgeSecretID = ''
      } catch {
        this.setStatus('Network error executing emergency purge', true)
      } finally {
        this.loading = false
      }
    },

    async saveUser(): Promise<void> {
      this.loading = true
      this.statusMessage = ''
      try {
        const groups = this.userForm.groupsText
          .split(',')
          .map(s => s.trim())
          .filter(Boolean)
        const resp = await fetch('/api/admin/users', {
          body: JSON.stringify({
            disabled: this.userForm.disabled,
            email: this.userForm.email,
            groups,
            password: this.userForm.provider === 'local' ? this.userForm.password : '',
            provider: this.userForm.provider,
            username: this.userForm.username,
          }),
          credentials: 'same-origin',
          headers: { 'content-type': 'application/json' },
          method: 'POST',
        })
        const data = await resp
          .json()
          .catch(() => ({}))
        if (!resp.ok) {
          this.handleAPIError(resp.status, data.error || 'Failed to save user')
          return
        }
        this.setStatus(`Saved user "${this.userForm.username}".`, false)
        this.userForm.password = ''
        await this.loadUsers()
      } catch {
        this.setStatus('Network error saving user', true)
      } finally {
        this.loading = false
      }
    },

    setStatus(msg: string, isError: boolean): void {
      this.statusMessage = msg
      this.statusIsError = isError
    },

    switchTab(tabId: string): void {
      this.activeTab = tabId
      this.confirmDeleteUser = ''
      this.statusMessage = ''
      if (tabId === 'stats') {
        void this.loadStats()
      } else if (tabId === 'users') {
        void this.loadUsers()
      } else if (tabId === 'audit') {
        void this.loadAudit()
      }
    },

    async testSMTPConnection(): Promise<void> {
      if (this.smtpTestLoading) {
        return
      }
      this.smtpTestLoading = true
      this.statusMessage = ''
      this.smtpTestResult = null
      try {
        const resp = await fetch('/api/admin/smtp/test', {
          body: JSON.stringify({ recipient_email: this.smtpTestRecipient }),
          credentials: 'same-origin',
          headers: { 'content-type': 'application/json' },
          method: 'POST',
        })
        const data = await resp
          .json()
          .catch(() => ({}))
        if (!resp.ok) {
          this.handleAPIError(resp.status, data.error || 'SMTP relay connection test failed')
          return
        }
        this.smtpTestResult = data
      } catch {
        this.setStatus('Network error testing SMTP relay connection', true)
      } finally {
        this.smtpTestLoading = false
      }
    },
  },

  name: 'AppAdmin',

  watch: {
    'authState.isAdmin'(isAdmin: boolean): void {
      if (isAdmin && authState.authenticated && !this.stats) {
        this.switchTab(this.activeTab)
      }
    },

    'userForm.provider'(val: string): void {
      if (val !== 'local') {
        this.userForm.password = ''
      }
    },
  },
})
</script>
