import type { authState } from './auth'

export interface ChannelOneEmailRequest {
  expiresAt?: Date | null
  notifyToken?: string
  recipientEmail: string
  secretId: string
}

export interface ChannelOneEmailResult {
  error?: string
  ok: boolean
  status?: number
}

/** Reports whether the current caller can invoke Server-Side Channel-1 SMTP delivery. */
export function canUseServerEmail(state: typeof authState): boolean {
  if (!state.smtpNotificationsEnabled) {
    return false
  }
  if (!state.authRequired || state.smtpAllowUnauthenticated) {
    return !state.authenticated || state.canSendEmail
  }
  return Boolean(state.authenticated && state.canSendEmail)
}

/** Extracts the key-free secret UUID from a short or full secret URL when an explicit ID prop isn't supplied. */
export function extractSecretIdFromURL(url: string): string {
  const hashIdx = (url || '').indexOf('#')
  if (hashIdx < 0) {
    return ''
  }
  const rawFrag = url.slice(hashIdx + 1)
  try {
    return decodeURIComponent(rawFrag).split('|')[0].trim()
  } catch {
    return rawFrag.split('|')[0].trim()
  }
}

/** Dispatches strictly secret_id + recipient_email (+ optional notify_token) to /api/notify/email, never decryption keys. */
export async function sendChannelOneServerEmail(
  req: ChannelOneEmailRequest,
): Promise<ChannelOneEmailResult> {
  const trimmedRecipient = (req.recipientEmail || '').trim()
  const trimmedSecretId = (req.secretId || '').trim()
  if (!trimmedRecipient || !trimmedSecretId) {
    return { error: 'Recipient email and secret ID are required', ok: false }
  }

  try {
    const resp = await fetch('/api/notify/email', {
      body: JSON.stringify({
        expires_at: req.expiresAt ? req.expiresAt.toISOString() : undefined,
        notify_token: req.notifyToken || undefined,
        recipient_email: trimmedRecipient,
        secret_id: trimmedSecretId,
      }),
      credentials: 'same-origin',
      headers: { 'content-type': 'application/json' },
      method: 'POST',
    })
    const data = await resp
      .json()
      .catch(() => ({}))
    if (!resp.ok) {
      let msg = data.error || 'Failed to dispatch Channel-1 notification email'
      if (resp.status === 502) {
        msg = 'SMTP relay rejected or failed to deliver the notification email'
      } else if (resp.status === 429) {
        msg = data.error || 'Email notification rate limit reached. Please wait before retrying.'
      }
      return { error: msg, ok: false, status: resp.status }
    }
    return { ok: true, status: resp.status }
  } catch {
    return { error: 'Network error dispatching notification email', ok: false }
  }
}
