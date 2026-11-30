import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { expect, test } from '@playwright/test';
import JSZip from 'jszip';

const repoRoot = path.resolve(__dirname, '..', '..', '..');
const cliDir = path.join(repoRoot, 'cmd', 'ots-cli');

async function createSecretInBrowser(
  page: import('@playwright/test').Page,
  secretText: string,
  options?: {
    reads?: number;
    expiryValue?: string;
    senderMarkdown?: string;
    attachment?: { name: string; mimeType: string; content: string };
  },
): Promise<string> {
  await page.goto('/');
  await expect(page).toHaveTitle(/OTS/i);

  if (options?.expiryValue) {
    const expirySelect = page.locator('#createSecretExpiry');
    if (await expirySelect.isVisible()) {
      await expirySelect.selectOption(options.expiryValue);
    }
  }

  if (options?.reads && options.reads > 1) {
    await page.getByRole('button', { name: `${options.reads} Reads` }).click();
  }

  if (options?.senderMarkdown) {
    await page.locator('.card-header button.btn-outline-primary').click();
    await page.getByRole('button', { name: /Markdown/i }).click();
    await page.locator('#modalSenderNoteInput').fill(options.senderMarkdown);
    await page.locator('.modal-footer button.btn-primary').click();
  }

  if (options?.attachment) {
    await page.locator('#createSecretFiles').setInputFiles({
      buffer: Buffer.from(options.attachment.content, 'utf8'),
      mimeType: options.attachment.mimeType,
      name: options.attachment.name,
    });
  }

  const secretInput = page.locator('#createSecretData');
  await expect(secretInput).toBeVisible();
  await secretInput.fill(secretText);

  await page.locator('form button[type="submit"]').click();
  const fullUrlInput = page.locator('input[readonly]').first();
  await expect(fullUrlInput).toBeVisible({ timeout: 10000 });
  return fullUrlInput.inputValue();
}

test.describe('OTS UI E2E Browser Testing', () => {
  test('1-phase lifecycle with expiry, masking toggle, and theme switcher', async ({ page }) => {
    const payload = `Browser 1-Phase Secret ${Date.now()}`;
    await page.goto('/');

    // Theme switcher updates data-bs-theme on <html>
    await page.locator('label[for="theme-dark"]').click();
    await expect(page.locator('html')).toHaveAttribute('data-bs-theme', 'dark');
    await page.locator('label[for="theme-light"]').click();
    await expect(page.locator('html')).toHaveAttribute('data-bs-theme', 'light');

    // Secret masking toggle adds/removes ots-masked-input class
    await page.getByRole('button', { name: /Mask/i }).click();
    await expect(page.locator('#createSecretData')).toHaveClass(/ots-masked-input/);
    await page.getByRole('button', { name: /Unmask/i }).click();
    await expect(page.locator('#createSecretData')).not.toHaveClass(/ots-masked-input/);

    const url = await createSecretInBrowser(page, payload, { expiryValue: '3600' });
    expect(url).toContain('/#');

    await page.goto(url);
    await page.locator('button.btn-success').click();
    await expect(page.locator('textarea[readonly]').first()).toHaveValue(payload, { timeout: 10000 });

    // Second visit in fresh page reports burned/missing error
    await page.goto('about:blank');
    await page.goto(url);
    await page.locator('button.btn-success').click();
    await expect(page.locator('.alert.alert-danger')).toBeVisible({ timeout: 10000 });
  });

  test('2-phase split-channel delivery retries wrong key without re-fetching ciphertext', async ({ page }) => {
    const payload = `Split-Channel Cached Secret ${Date.now()}`;
    await createSecretInBrowser(page, payload);

    await page.getByRole('tab', { name: /Split-Channel Delivery/i }).click();
    const readonlyInputs = page.locator('input[readonly]');
    const shortUrl = await readonlyInputs.nth(0).inputValue();
    const decKey = await readonlyInputs.nth(1).inputValue();
    expect(shortUrl).toContain('/#');
    expect(decKey.length).toBeGreaterThanOrEqual(20);

    await page.goto(shortUrl);
    const keyInput = page.locator('#decryptionKeyInput');
    await expect(keyInput).toBeVisible();

    // Wrong key -> shows error alert, retains cached ciphertext
    await keyInput.fill('WrongDecryptionKey!');
    await page.locator('button.btn-success').click();
    await expect(page.locator('.alert.alert-danger')).toBeVisible({ timeout: 10000 });

    // Right key -> succeeds locally from cached ciphertext
    await keyInput.fill(decKey);
    await page.locator('button.btn-success').click();
    await expect(page.locator('textarea[readonly]').first()).toHaveValue(payload, { timeout: 10000 });
  });

  test('attachments, formatted Markdown XSS sanitization, and JSZip SHA256SUMS bundle', async ({ page }) => {
    const payload = `Attachment Bundle Secret ${Date.now()}`;
    const url = await createSecretInBrowser(page, payload, {
      attachment: {
        content: 'bundle-attachment-body',
        mimeType: 'text/plain',
        name: 'bundle-note.txt',
      },
      senderMarkdown: '**VerifiedNote** <script>alert(1)</script><img src=x onerror=alert(2)>',
    });

    await page.goto(url);
    await page.locator('button.btn-success').click();
    await expect(page.locator('textarea[readonly]').first()).toHaveValue(payload, { timeout: 10000 });

    // Markdown rendered cleanly with XSS tags removed
    const noteContainer = page.locator('.formatted-note-content');
    await expect(noteContainer).toBeVisible();
    const noteHtml = await noteContainer.innerHTML();
    expect(noteHtml).toContain('<strong>VerifiedNote</strong>');
    expect(noteHtml).not.toContain('<script');
    expect(noteHtml).not.toContain('onerror');

    // Download ZIP bundle and verify SHA256SUMS + attachment entries
    const downloadPromise = page.waitForEvent('download');
    await page.locator('.card-header button.btn-outline-primary').click();
    const download = await downloadPromise;
    const downloadPath = await download.path();
    expect(downloadPath).toBeTruthy();

    const zipBytes = fs.readFileSync(downloadPath!);
    const zip = await JSZip.loadAsync(zipBytes);
    expect(Object.keys(zip.files)).toContain('secret.txt');
    expect(Object.keys(zip.files)).toContain('note.md');
    expect(Object.keys(zip.files)).toContain('bundle-note.txt');
    expect(Object.keys(zip.files)).toContain('SHA256SUMS');
    const manifest = await zip.file('SHA256SUMS')!.async('string');
    expect(manifest).toContain('bundle-note.txt');
    expect(manifest).toContain('secret.txt');
  });

  test('multi-read creation, sender burn button, and 401 auth-disabled UX', async ({ page }) => {
    // 1. Multi-read (2 reads) -> burn after 1st read
    const url = await createSecretInBrowser(page, `Burnable Multi Secret ${Date.now()}`, { reads: 2 });

    // Burn directly from DisplayURL sender footer
    await page.locator('.card-footer button.btn-outline-danger').click();
    await page.getByRole('button', { name: /Permanently Burn Secret/i }).click();
    await expect(page.getByText(/Secret Permanently Burned/i)).toBeVisible({ timeout: 10000 });

    await page.goto(url);
    await page.locator('button.btn-success').click();
    await expect(page.locator('.alert.alert-danger')).toBeVisible({ timeout: 10000 });

    // 2. Simulated 401 Unauthorized on /api/isWritable disables creation UI cleanly
    await page.route('**/api/isWritable', (route) =>
      route.fulfill({
        body: JSON.stringify({ error: 'Authentication required' }),
        contentType: 'application/json',
        status: 401,
      }),
    );
    await page.goto('/');
    await expect(page.locator('#createSecretData')).toBeHidden({ timeout: 5000 });
  });

  test('CLI and Browser cross-decryption interoperability', async ({ page }) => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ots-e2e-xdec-'));
    try {
      // A) Browser encrypts -> ots-cli decrypts & extracts attachment
      const browserSecret = `Browser-To-CLI-${Date.now()}`;
      const browserUrl = await createSecretInBrowser(page, browserSecret, {
        attachment: {
          content: 'from-browser-attachment',
          mimeType: 'text/plain',
          name: 'from-browser.txt',
        },
      });

      const cliFetched = execFileSync(
        'go',
        ['run', '.', 'fetch', '--file-dir', tmpDir, browserUrl],
        { cwd: cliDir, encoding: 'utf8', timeout: 60000 },
      );
      expect(cliFetched.trim()).toBe(browserSecret);
      expect(fs.readFileSync(path.join(tmpDir, 'from-browser.txt'), 'utf8')).toBe('from-browser-attachment');

      // B) ots-cli encrypts -> Browser decrypts
      const cliSecret = `CLI-To-Browser-${Date.now()}`;
      const cliAtt = path.join(tmpDir, 'from-cli.txt');
      fs.writeFileSync(cliAtt, 'from-cli-attachment', 'utf8');
      const cliCreatedOut = execFileSync(
        'go',
        ['run', '.', 'create', '--instance', 'http://127.0.0.1:3000/', '-f', cliAtt, cliSecret],
        { cwd: cliDir, encoding: 'utf8', timeout: 60000 },
      );
      const cliUrl = cliCreatedOut
        .split(/\r?\n/)
        .map((l) => l.trim())
        .find((l) => l.startsWith('http://127.0.0.1:3000') && l.includes('#'));
      expect(cliUrl).toBeTruthy();

      await page.goto('about:blank');
      await page.goto(cliUrl!);
      await page.locator('button.btn-success').click();
      await expect(page.locator('textarea[readonly]').first()).toHaveValue(cliSecret, { timeout: 10000 });
      await expect(page.getByText('from-cli.txt')).toBeVisible();
    } finally {
      fs.rmSync(tmpDir, { force: true, recursive: true });
    }
  });
});
