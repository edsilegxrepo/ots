# Detailed UI / UX Analysis & Enhancement Recommendations (UI.md)

Target Release: v1.60.x  
Implementation Status (`v1.60.x`): **Implemented** *(All workspace, copy, key-gen, Zip/SHA-256, Burn, QR, Rich Note, conditional expiry pills `<= 5`, mobile UX refinements, and Phase B multi-provider discovery UI shipped across `v1.50.2`–`v1.60.x`; pre-reveal countdown intentionally omitted to avoid an unauthenticated ID/TTL probe oracle).*

This document details the user interface, accessibility, visual presentation, and user experience enhancement recommendations for the Vue 3 Single Page Application (src/app.vue, src/components/create.vue, src/components/display-url.vue, src/components/secret-display.vue, src/components/navbar.vue).

---

## Executive Summary

Following a detailed audit of the Vue 3 frontend components, key UI and UX refinements have been identified to streamline secret creation, mobile touch interaction feedback, passphrase generation, receiver burn warnings, and repository link reconciliation.

---

## 1. Repository Link Reconciliation (`src/app.vue`)

- Reconciled (`v1.50.x`): Updated footer link to `https://github.com/edsilegxrepo/ots`.

---

## 2. Secret Link Copying & Mobile Usability Refinements (src/components/create.vue & src/components/clipboard-button.vue)

### Existing Implementation Audit
Upon inspecting src/components/display-url.vue (lines 52-73), Dual-Channel Delivery is already 100% implemented with 2 distinct copy buttons:
1. Short Link (without key) copy button (`:content="shortUrl"`).
2. Decryption Key copy button (`:content="securePassword"`).

### Proposed Mobile UX Refinement: Transient Button-Level Feedback
- Existing Setup: Copy buttons currently rely on desktop tooltips (`title="Copy to clipboard"`), which fail to display on mobile touchscreens.
- Proposed Refinement: Update src/components/clipboard-button.vue to provide immediate button-level state switching (e.g. icon temporarily changes to a checkmark and label to "Copied!" for 2,000ms before reverting), giving clear visual confirmation on touch devices.

---

## 3. Passphrase Length & Generator Upgrade (src/components/create.vue)

- Current State: The secret creation view auto-generates a 20-character CSPRNG key (~119 bits of entropy).
- Recommendation:
  - Upgrade default auto-generated secret key length from 20 characters to 32 characters (`passwordLength = 32`), boosting entropy to 190.5 bits and directly aligning key strength with the 256-bit AES-256-GCM cipher engine.
  - Add an inline 1-Click Password Generator ("Gen Pass") button directly in the creation form for custom passphrases.
  - Display an inline Entropy / Strength Indicator (Weak / Good / Strong) when custom passphrases are entered.

---

## 4. Destruction Alert & Plaintext Save Shortcuts (src/components/secret-display.vue)

### Existing Implementation Audit
Upon inspecting src/components/secret-display.vue (lines 18-24), a full Zip bundle download button (`downloadBundle`) is already implemented.

### Proposed Refinement: Burn Alert Banner & Direct Text Save
- Burn Alert Banner: Render a prominent warning banner when a secret is displayed with zero remaining reads:
  > Burned Secret Alert: This secret has been permanently deleted from server memory. Copy or save your content now before closing this tab.
- Plaintext Save (.txt): Add a direct "Save as Text (.txt)" shortcut alongside the Zip bundle downloader for receivers who only need to save the text payload without unzipping an archive.

---

## 5. Monospace Code Readability & Dark Mode Polish

- Monospace Pre Blocks: Ensure code snippets and secret text areas use font-family: var(--bs-font-monospace) with white-space: pre-wrap and subtle background tinting (var(--bs-tertiary-bg)) to prevent line clipping for long SSH keys, JSON blocks, or API tokens.
- Badge Styling: Continue using the monospaced extension badges (.png, .pdf, .zip) added under Attach Files: with dark-mode high-contrast borders.

---

## 6. Summary Table of Recommended UI Enhancements

| Component | Target Area | Recommended UI / UX Enhancement | Benefit |
| :--- | :--- | :--- | :--- |
| src/app.vue | Footer | Update GitHub link to github.com/edsilegxrepo/ots | Correct repository reference |
| src/components/clipboard-button.vue | Clipboard Buttons | Add transient "Copied!" button state for 2,000ms | Immediate feedback on mobile touchscreens |
| src/components/create.vue | Secret Creation | Upgrade auto-key to 32 chars, add "Gen Pass" button & Strength Meter | Higher passphrase entropy matching AES-256 |
| src/components/secret-display.vue | Secret Receiver | Add Burn Warning Banner & Direct "Save as Text (.txt)" shortcut | Prevents accidental data loss |
| src/components/navbar.vue | Header | Preserve High-Contrast Auto / Dark / Light theme toggle | Enhanced night-mode accessibility |
| src/components/create.vue | Form Shortcuts | Add Cmd+Enter / Ctrl+Enter creation shortcut | Faster workflow for power users |
| src/components/display-url.vue | Secret Link | Add QR Code generator modal for instant mobile scanning | Easy mobile link sharing |
| `src/components/secret-display.vue` | Secret Receiver | Pre-reveal countdown intentionally omitted *(no unauthenticated ID/TTL probe oracle; post-create countdown lives on `display-url.vue`)* | Preserves secret ID secrecy |
| src/components/message-modal.vue | Sender Modal | Add JSON icon & Multi-MIME "Copy Rich HTML" button for Outlook/Teams | Formatted rich text pasting in Outlook & Teams |
| src/components/secret-display.vue | Secret Receiver | Add Rendered / Raw Source Code toggle for received notes | Flexibility to inspect raw HTML/MD source |

---

## 7. Additional Enterprise UI / UX Polish Roadmap

1. **Cmd/Ctrl + Enter Keyboard Shortcut (`src/components/create.vue`):**
   - Pressing `Cmd + Enter` (macOS) or `Ctrl + Enter` (Windows/Linux) inside the secret creation textarea automatically submits the form, accelerating secret creation for DevOps & SRE power users.

2. **QR Code Generator for Secret Sharing (`src/components/display-url.vue`):**
   - Adds an optional 1-click QR code display toggle on the generated URL page, allowing users to scan secret links directly onto mobile phones without manually copying text.

3. **Post-Create Secret TTL Countdown Badge (`src/components/display-url.vue`):**
   - Displays a dynamic expiration countdown badge on `display-url.vue` for the sender; pre-reveal countdowns on `secret-display.vue` were intentionally omitted so unauthenticated GET requests cannot probe secret TTL or existence prior to explicit reveal.

4. **Visual Segmented Controls for Expiry & Reads (`src/components/create.vue`):**
   - Replaces standard HTML select dropdowns with sleek segmented pill buttons for quick 1-tap selection of lifetime duration and read count limits.

---

## 8. Sender & Receiver Message Formatting Refinements

### A. Sender Message Modal Icon Standardization (`src/components/message-modal.vue`)
- Update the JSON format radio button label icon in `src/components/message-modal.vue` to `<i class="fas fa-brackets-curly me-1" />` (or `<i class="fas fa-code me-1" />`) to ensure a high-contrast icon displays consistently across all browsers and theme modes.

### B. Multi-MIME "Copy Rich HTML" for Outlook & Teams Compatibility (`src/components/message-modal.vue`)
- **Problem Statement:** Standard browser copy actions write payloads exclusively as `text/plain`. When pasted into Microsoft Outlook, Microsoft Teams, Slack, or Word, the text is pasted as raw code (`<div style="...">...</div>` or `### Header`) rather than rendered formatted cards.
- **Enhancement:** Add a **"Copy Rich HTML"** button (`<button class="btn btn-outline-success">`) equipped with a render icon (`<i class="fas fa-wand-magic-sparkles me-1" />`) alongside standard copy controls.
- **Clipboard Mechanism:** Uses `navigator.clipboard.write([new ClipboardItem({ 'text/html': htmlBlob, 'text/plain': textBlob })])` to write both `text/html` and `text/plain` MIME types to the OS clipboard concurrently.
- **User Impact:** When pasted into Outlook or Teams, the client reads the `text/html` payload from the clipboard and **renders the rich HTML card natively with colored alert boxes, links, and bold typography**. Markdown templates are automatically converted to styled HTML prior to clipboard write.

### C. Receiver Note Display & Raw Source Toggle (`src/components/secret-display.vue`)
- **Current Behavior:** Decrypted notes are automatically rendered as XSS-sanitized HTML (`v-html`) for HTML/MD notes, pretty-printed code for JSON notes, and monospaced text for plain text notes.
- **Enhancement:** Add a **"Rendered / Raw Source"** toggle button on the receiver note display card, allowing receivers to seamlessly switch between viewing the rendered HTML/Markdown visual card and inspecting the un-rendered raw source code text.

---

## 9. Multi-Provider Auth & Concurrent UI Controls (`src/auth.ts`, `navbar.vue`, `create.vue`, `admin.vue`)
- **Capability Discovery (`authProviders`):** `/api/settings` returns `authProviders` (array of enabled connector names alongside `authProvider`, e.g. `["local", "ldap", "oidc", "forwardauth"]` when `authProvider === "multi"`). `hasAuthProvider(provider)` falls back cleanly to `[authProvider]` when `authProviders` is absent.
- **Concurrent Lock Overlays & Navbar Controls:** Unauthenticated UI views evaluate `hasAuthProvider(...)` independently so Password Sign-In (`#otsAuthLockCard` / `#otsLoginBtn` for `local` and `ldap`) and OIDC SSO (`#otsAuthOIDCCard` / `#otsOIDCLoginBtn`) appear concurrently without muting each other (`#otsAuthForwardCard` renders when ForwardAuth is the sole proxy prompt).
- **Admin User Directory (`admin.vue`):** The Admin Users tab provider selector exposes `local`, `ldap`, `forwardauth`, and `oidc`, disabling and clearing password inputs for passwordless non-`local` accounts.
- **Provider-Aware Sign Out:** `#otsLogoutBtn` renders for cookie-backed sessions (`local`, `oidc`, `ldap`) and hides automatically when `authState.user.provider === "forwardauth"`, preventing ineffective local logout actions under reverse-proxy SSO even in multi-auth setups.
