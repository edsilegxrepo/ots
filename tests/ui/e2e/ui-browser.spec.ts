import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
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

    // Verify Generate Message modal restricts mailto strictly to Full Link & Dual Link tabs
    await page.locator('button[title*="Generate Enterprise Delivery"]').click();
    await expect(page.locator('#otsOpenEmailClientBtn')).toBeVisible();
    await page.locator('.modal button.nav-link').nth(1).click(); // Dual Link
    await expect(page.locator('#otsOpenEmailClientBtn')).toBeVisible();
    await page.locator('.modal button.nav-link').nth(2).click(); // Dual Key
    await expect(page.locator('#otsOpenEmailClientBtn')).toHaveCount(0);
    await expect(page.locator('#otsMailtoChannelGuardNotice')).toBeVisible();
    await page.locator('.modal-header button.btn-close').click();

    await page.goto(shortUrl);
    const keyInput = page.locator('#decryptionKeyInput');
    await expect(keyInput).toBeVisible();

    // Wrong key -> shows specific invalid-key error alert, retains cached ciphertext
    await keyInput.fill('WrongDecryptionKey!');
    await page.locator('button.btn-success').click();
    await expect(page.locator('.alert.alert-danger')).toContainText(/Invalid decryption key/i, { timeout: 10000 });

    // Right key -> succeeds locally from cached ciphertext
    await keyInput.fill(decKey);
    await page.locator('button.btn-success').click();
    await expect(page.locator('textarea[readonly]').first()).toHaveValue(payload, { timeout: 10000 });
  });

  test('1-phase corrupted fragment key unlocks manual recovery without losing ciphertext', async ({ page }) => {
    const payload = `Bad Fragment Recovery Secret ${Date.now()}`;
    const fullUrl = await createSecretInBrowser(page, payload);
    const [baseHash, decKey] = decodeURIComponent(fullUrl).split('|');
    expect(decKey.length).toBeGreaterThanOrEqual(20);

    await page.goto(`${baseHash}|CorruptedTruncatedKey`);
    await expect(page.locator('#decryptionKeyInput')).toHaveCount(0);
    await page.locator('button.btn-success').click();
    await expect(page.locator('.alert.alert-danger')).toContainText(/Invalid decryption key/i, { timeout: 10000 });

    const recoveryInput = page.locator('#decryptionKeyInput');
    await expect(recoveryInput).toBeVisible();
    await recoveryInput.fill(decKey);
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

    // 2. Simulated 401 Unauthorized on /api/isWritable locks creation UI with Sign In prompt
    await page.route('**/api/isWritable', (route) =>
      route.fulfill({
        body: JSON.stringify({ error: 'Authentication required' }),
        contentType: 'application/json',
        status: 401,
      }),
    );
    await page.goto('/');
    await expect(page.locator('#createSecretData')).toBeHidden({ timeout: 5000 });
    await expect(page.locator('#otsAuthLockCard')).toBeVisible();
  });

  test('local auth login modal unlocks creation form and supports sign-out', async ({ page }) => {
    let signedIn = false;

    await page.route('**/api/settings', (route) =>
      route.fulfill({
        body: JSON.stringify({
          acceptedFileTypes: '',
          appTitle: 'OTS',
          authProvider: 'local',
          authRequired: true,
          disableFileAttachment: false,
          maxAttachmentSizeTotal: 10485760,
        }),
        contentType: 'application/json',
        status: 200,
      }),
    );
    await page.route('**/api/auth/me', (route) =>
      route.fulfill({
        body: JSON.stringify(
          signedIn
            ? { authenticated: true, groups: ['OTS-Creators'], provider: 'local', username: 'bob' }
            : { authenticated: false },
        ),
        contentType: 'application/json',
        status: signedIn ? 200 : 401,
      }),
    );
    await page.route('**/api/isWritable', (route) =>
      route.fulfill({
        status: signedIn ? 204 : 401,
      }),
    );
    await page.route('**/api/auth/login', (route) => {
      signedIn = true;
      return route.fulfill({
        body: JSON.stringify({
          status: 'success',
          user: { groups: ['OTS-Creators'], provider: 'local', username: 'bob' },
        }),
        contentType: 'application/json',
        status: 200,
      });
    });
    await page.route('**/api/auth/logout', (route) => {
      signedIn = false;
      return route.fulfill({
        body: JSON.stringify({ status: 'success' }),
        contentType: 'application/json',
        status: 200,
      });
    });

    await page.goto('/');
    await expect(page.locator('#otsAuthLockCard')).toBeVisible({ timeout: 5000 });
    await page.locator('#otsLockSignInBtn').click();
    await expect(page.locator('#otsLoginModal')).toBeVisible();

    await page.locator('#loginUsername').fill('bob');
    await page.locator('#loginPassword').fill('ValidPass123!');
    await page.locator('#otsLoginSubmitBtn').click();

    await expect(page.locator('#otsLoginModal')).toBeHidden();
    await expect(page.locator('#otsUserBadge')).toContainText('bob');
    await expect(page.locator('#createSecretData')).toBeVisible({ timeout: 5000 });

    await page.locator('#otsLogoutBtn').click();
    await expect(page.locator('#otsAuthLockCard')).toBeVisible({ timeout: 5000 });
    await expect(page.locator('#otsLoginBtn')).toBeVisible();
  });

  test('live local-auth IAM server enforces login modal, real cookie creation, and sign-out in Chromium', async ({ page }) => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ots-e2e-iam-'));
    const binExt = process.platform === 'win32' ? '.exe' : '';
    const binPath = path.join(tmpDir, `ots-e2e${binExt}`);
    const usersFile = path.join(tmpDir, 'users.yaml');
    const iamFile = path.join(tmpDir, 'iam.yaml');

    const port = await new Promise<number>((resolve, reject) => {
      const srv = net.createServer();
      srv.listen(0, '127.0.0.1', () => {
        const addr = srv.address();
        srv.close(() => {
          if (addr && typeof addr === 'object') {
            resolve(addr.port);
          } else {
            reject(new Error('failed to allocate port'));
          }
        });
      });
      srv.on('error', reject);
    });

    execFileSync(
      'go',
      ['run', '.', 'user', 'add', '--username', 'alice', '--groups', 'OTS-Creators', '--users-file', usersFile, '--password-stdin'],
      { cwd: cliDir, input: 'ValidPass123!\n', timeout: 60000 },
    );
    fs.writeFileSync(
      iamFile,
      [
        'enabled: true',
        'connector: "local"',
        `usersFilePath: ${JSON.stringify(usersFile)}`,
        'protectedEndpoints: ["/api/create", "/api/create/raw"]',
        'policy:',
        '  defaultPolicy: "deny"',
        '  allowedGroups: ["OTS-Creators"]',
        '',
      ].join('\n'),
      'utf8',
    );
    execFileSync('go', ['build', '-o', binPath, '.'], { cwd: repoRoot, timeout: 120000 });

    const baseUrl = `http://127.0.0.1:${port}`;
    const child = spawn(binPath, ['--listen', `127.0.0.1:${port}`, '--storage-type', 'mem', '--iam-config', iamFile], {
      cwd: repoRoot,
      stdio: 'ignore',
    });

    try {
      await expect
        .poll(
          async () => {
            try {
              const res = await fetch(`${baseUrl}/api/healthz`);
              return res.status;
            } catch {
              return 0;
            }
          },
          { timeout: 15000 },
        )
        .toBe(200);

      await page.goto(baseUrl);
      await expect(page.locator('#otsAuthLockCard')).toBeVisible({ timeout: 10000 });
      await expect(page.locator('#createSecretData')).toBeHidden();

      await page.locator('#otsLockSignInBtn').click();
      await expect(page.locator('#otsLoginModal')).toBeVisible();

      // Wrong password renders inline error
      await page.locator('#loginUsername').fill('alice');
      await page.locator('#loginPassword').fill('WrongPassword!');
      await page.locator('#otsLoginSubmitBtn').click();
      await expect(page.locator('#otsLoginModal .alert-danger')).toBeVisible({ timeout: 10000 });

      // Valid password unlocks form and allows real encrypted secret creation + anonymous redemption
      await page.locator('#loginPassword').fill('ValidPass123!');
      await page.locator('#otsLoginSubmitBtn').click();
      await expect(page.locator('#otsLoginModal')).toBeHidden({ timeout: 10000 });
      await expect(page.locator('#otsUserBadge')).toContainText('alice');
      await expect(page.locator('#createSecretData')).toBeVisible();

      await page.locator('#createSecretData').fill('Real-IAM-Cookie-Secret');
      await page.locator('form button[type="submit"]').click();
      const shareInput = page.locator('input[readonly]').first();
      await expect(shareInput).toBeVisible({ timeout: 10000 });
      const secretUrl = await shareInput.inputValue();

      await page.locator('#otsLogoutBtn').click();
      await expect(page.locator('#otsAuthLockCard')).toBeVisible({ timeout: 5000 });

      // Anonymous recipient still reads and burns without signing in
      await page.goto(secretUrl);
      await page.locator('button.btn-success').click();
      await expect(page.locator('textarea[readonly]').first()).toHaveValue('Real-IAM-Cookie-Secret', { timeout: 10000 });
    } finally {
      await new Promise<void>((resolve) => {
        if (child.exitCode !== null || child.killed) {
          resolve();
          return;
        }
        child.once('exit', () => resolve());
        child.kill();
      });
      fs.rmSync(tmpDir, { force: true, maxRetries: 5, recursive: true, retryDelay: 200 });
    }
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
