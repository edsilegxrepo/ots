import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { flushPromises, mount } from "@vue/test-utils";
import JSZip from "jszip";
import appCrypto from "../../../src/crypto";
import OTSMeta from "../../../src/ots-meta";
import { authState, resetAuthState } from "../../../src/auth";
import AppAdmin from "../../../src/components/admin.vue";
import AppCreate from "../../../src/components/create.vue";
import AppDisplayURL from "../../../src/components/display-url.vue";
import AppLoginModal from "../../../src/components/login-modal.vue";
import AppNavbar from "../../../src/components/navbar.vue";
import AppSecretDisplay from "../../../src/components/secret-display.vue";
import GrowArea from "../../../src/components/growarea.vue";

beforeAll(async () => {
  if (!window.crypto?.subtle) {
    const nodeCrypto = await import("node:crypto");
    Object.defineProperty(window, "crypto", {
      configurable: true,
      value: nodeCrypto.webcrypto,
    });
  }
});

describe("crypto.ts and OTSMeta serialization", () => {
  it("encrypts and decrypts payloads using AES-256-GCM (OTSGCM2 HKDF-SHA256 + AAD)", async () => {
    const cipherBytes = await appCrypto.encBytes("super-secret-note", "CorrectPassphrase123!");
    expect(cipherBytes.byteLength).toBeGreaterThan(35);
    expect(new TextDecoder("utf8").decode(cipherBytes.slice(0, 7))).toBe("OTSGCM2");

    const plainBytes = await appCrypto.decBytes(cipherBytes, "CorrectPassphrase123!");
    expect(new TextDecoder("utf8").decode(plainBytes)).toBe("super-secret-note");

    // Header AAD tampering must fail authentication
    const tamperedHeader = new Uint8Array(cipherBytes);
    tamperedHeader[10] ^= 0x01;
    await expect(appCrypto.decBytes(tamperedHeader, "CorrectPassphrase123!")).rejects.toThrow();

    await expect(appCrypto.decBytes(cipherBytes, "WrongPassphrase")).rejects.toThrow();
    await expect(appCrypto.decBytes(new Uint8Array([1, 2, 3]), "any")).rejects.toThrow();
  });

  it("serializes and deserializes plain secrets vs OTSM2 binary envelope with sender note & files", async () => {
    const plainMeta = new OTSMeta();
    plainMeta.secret = "just-text";
    expect(new TextDecoder("utf8").decode(await plainMeta.serializeBytes())).toBe("just-text");
    expect(new OTSMeta("just-text").secret).toBe("just-text");

    const richMeta = new OTSMeta();
    richMeta.secret = "payload-with-meta";
    richMeta.message = "x".repeat(250);
    richMeta.messageFormat = "invalid-format";
    expect(richMeta.message.length).toBe(200);
    expect(richMeta.messageFormat).toBe("text");

    richMeta.messageFormat = "md";
    richMeta.message = "Read carefully";
    richMeta.files.push(new File(["hello-file"], "hello.txt", { type: "text/plain" }));

    const rawBytes = await richMeta.serializeBytes();
    expect(new TextDecoder("utf8").decode(rawBytes.slice(0, 5))).toBe("OTSM2");

    const parsed = OTSMeta.fromBytes(rawBytes);
    expect(parsed.secret).toBe("payload-with-meta");
    expect(parsed.message).toBe("Read carefully");
    expect(parsed.messageFormat).toBe("md");
    expect(parsed.files).toHaveLength(1);
    expect(parsed.files[0].name).toBe("hello.txt");
    expect(await parsed.files[0].text()).toBe("hello-file");
  });
});

describe("GrowArea pasteFile event", () => {
  it("emits pasteFile when pasting non-string clipboard items", async () => {
    const wrapper = mount(GrowArea, { props: { modelValue: "" } });
    const fakeFile = new File(["png"], "clip.png", { type: "image/png" });
    const textarea = wrapper.find("textarea");

    await textarea.trigger("paste", {
      clipboardData: {
        items: [{ kind: "file", getAsFile: () => fakeFile }],
      },
    });

    expect(wrapper.emitted("pasteFile")).toBeTruthy();
    expect(wrapper.emitted("pasteFile")?.[0]).toEqual([fakeFile]);
  });
});

describe("AppDisplayURL component", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("builds full/split URLs, updates countdown, and burns secret", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: true,
        status: 200,
      }),
    );

    const future = new Date(Date.now() + 90_000);
    const wrapper = mount(AppDisplayURL, {
      global: {
        mocks: { $t: (k: string) => k },
        stubs: {
          "app-burn-modal": {
            props: ["show", "secretId"],
            template: '<button data-test="confirm-burn" @click="$emit(\'confirm\')" />',
          },
          "app-burned-display": { template: '<div data-test="burned-view">burned</div>' },
          "app-clipboard-button": true,
          "app-message-modal-button": true,
          "app-qr-button": true,
        },
      },
      props: {
        expiresAt: future,
        secretId: "sec-123",
        securePassword: "pw|pipe",
      },
    });

    expect(wrapper.find('input[readonly]').element).toBeDefined();
    expect((wrapper.find("input[readonly]").element as HTMLInputElement).value).toContain(
      "#sec-123%7Cpw%7Cpipe",
    );

    // Switch to Split-Channel Delivery tab
    const tabs = wrapper.findAll('button[role="tab"]');
    await tabs[1].trigger("click");
    const inputs = wrapper.findAll("input[readonly]");
    expect((inputs[0].element as HTMLInputElement).value).toContain("#sec-123");
    expect((inputs[1].element as HTMLInputElement).value).toBe("pw|pipe");

    // Burn flow
    await wrapper.find('[data-test="confirm-burn"]').trigger("click");
    await flushPromises();
    expect(wrapper.find('[data-test="burned-view"]').exists()).toBe(true);
    wrapper.unmount();
  });
});

describe("AppSecretDisplay two-phase retry & ZIP bundle", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("caches fetched ciphertext across wrong-key retries without re-fetching", async () => {
    const rawMeta = new OTSMeta();
    rawMeta.secret = "two-phase-decrypted";
    rawMeta.message = "Note **bold**";
    rawMeta.messageFormat = "md";
    rawMeta.files.push(new File(["abc"], "../../evil.txt", { type: "text/plain" }));
    const metaBytes = await rawMeta.serializeBytes();
    const cipherBytes = await appCrypto.encBytes(metaBytes, "RightPass99!");

    const fetchMock = vi.fn().mockResolvedValue({
      arrayBuffer: async () => cipherBytes.buffer.slice(cipherBytes.byteOffset, cipherBytes.byteOffset + cipherBytes.byteLength),
      headers: new Headers({
        "Content-Type": "application/octet-stream",
        "X-Reads-Remaining": "0",
      }),
      status: 200,
    });
    vi.stubGlobal("fetch", fetchMock);

    const origCreate = window.URL.createObjectURL;
    const origRevoke = window.URL.revokeObjectURL;
    window.URL.createObjectURL = () => "blob:mock-item";
    window.URL.revokeObjectURL = vi.fn();

    try {
      const wrapper = mount(AppSecretDisplay, {
        global: {
          mocks: { $t: (k: string) => k },
          stubs: {
            "app-burn-modal": true,
            "app-burned-display": true,
            "app-clipboard-button": true,
            "app-qr-button": true,
            FilesDisplay: true,
            GrowArea: true,
          },
        },
        props: {
          secretId: "sec-two-phase",
          securePassword: null,
        },
      });

      // Attempt 1 with wrong key (WebCrypto HKDF + AES-GCM runs asynchronously)
      await wrapper.find("#decryptionKeyInput").setValue("WrongPass");
      await wrapper.find("button.btn-success").trigger("click");
      await vi.waitFor(() => {
        expect(fetchMock).toHaveBeenCalledTimes(1);
        expect(wrapper.emitted("error")?.length).toBeGreaterThanOrEqual(2);
      }, { timeout: 5000 });
      expect(wrapper.emitted("error")?.at(-1)).toEqual(["alert-invalid-decryption-key"]);

      // Attempt 2 with right key reuses cached ciphertext (still only 1 fetch call!)
      await wrapper.find("#decryptionKeyInput").setValue("RightPass99!");
      await wrapper.find("button.btn-success").trigger("click");
      await vi.waitFor(() => {
        expect(wrapper.vm.$data.secret).toBe("two-phase-decrypted");
      }, { timeout: 5000 });
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(wrapper.vm.$data.fetchedCiphertext).toBeNull();
      expect(wrapper.vm.$data.inputPassword).toBe("");

      // Test downloadBundle produces ZIP with sanitized entry + SHA256SUMS
      let capturedBlob: Blob | null = null;
      window.URL.createObjectURL = (b: Blob) => {
        capturedBlob = b;
        return "blob:bundle";
      };
      await (wrapper.vm as unknown as { downloadBundle: () => Promise<void> }).downloadBundle();
      expect(capturedBlob).not.toBeNull();
      const loadedZip = await JSZip.loadAsync(await capturedBlob!.arrayBuffer());
      expect(Object.keys(loadedZip.files)).toContain("secret.txt");
      expect(Object.keys(loadedZip.files)).toContain("note.md");
      expect(Object.keys(loadedZip.files)).toContain("evil.txt");
      expect(Object.keys(loadedZip.files)).toContain("SHA256SUMS");
      expect(Object.keys(loadedZip.files).some((n) => n.includes(".."))).toBe(false);

      wrapper.unmount();
      expect(wrapper.vm.$data.secret).toBeNull();
    } finally {
      window.URL.createObjectURL = origCreate;
      window.URL.revokeObjectURL = origRevoke;
    }
  });

  it("recovers from corrupted 1-phase fragment key manually and zeros cached ciphertext on unmount", async () => {
    const rawMeta = new OTSMeta();
    rawMeta.secret = "one-phase-recovered";
    const cipherBytes = await appCrypto.encBytes(await rawMeta.serializeBytes(), "FullRightKey1!");

    const fetchMock = vi.fn().mockResolvedValue({
      arrayBuffer: async () => cipherBytes.buffer.slice(cipherBytes.byteOffset, cipherBytes.byteOffset + cipherBytes.byteLength),
      headers: new Headers({ "Content-Type": "application/octet-stream", "X-Reads-Remaining": "0" }),
      status: 200,
    });
    vi.stubGlobal("fetch", fetchMock);

    const origCreate = window.URL.createObjectURL;
    const origRevoke = window.URL.revokeObjectURL;
    window.URL.createObjectURL = () => "blob:mock-item";
    window.URL.revokeObjectURL = vi.fn();

    try {
      const wrapper = mount(AppSecretDisplay, {
        global: {
          mocks: { $t: (k: string) => k },
          stubs: {
            "app-burn-modal": true,
            "app-burned-display": true,
            "app-clipboard-button": true,
            "app-qr-button": true,
            FilesDisplay: true,
            GrowArea: true,
          },
        },
        props: {
          secretId: "sec-bad-fragment",
          securePassword: "TruncatedBadKey",
        },
      });

      expect(wrapper.find("#decryptionKeyInput").exists()).toBe(false);
      await wrapper.find("button.btn-success").trigger("click");
      await vi.waitFor(() => {
        expect(wrapper.emitted("error")?.at(-1)).toEqual(["alert-invalid-decryption-key"]);
      }, { timeout: 5000 });

      // Manual key entry fallback is now unlocked while ciphertext stays cached
      expect(wrapper.find("#decryptionKeyInput").exists()).toBe(true);
      const cachedRef = wrapper.vm.$data.fetchedCiphertext as Uint8Array;
      expect(cachedRef).toBeInstanceOf(Uint8Array);
      expect(cachedRef.length).toBeGreaterThan(0);

      // Unmount zeros buffer and clears cached secret/key state
      wrapper.unmount();
      expect(Array.from(cachedRef).every((b) => b === 0)).toBe(true);
      expect(wrapper.vm.$data.fetchedCiphertext).toBeNull();
      expect(wrapper.vm.$data.inputPassword).toBe("");
      expect(fetchMock).toHaveBeenCalledTimes(1);

      // Remount and verify full manual recovery succeeds without re-fetch after initial bad key
      const wrapper2 = mount(AppSecretDisplay, {
        global: {
          mocks: { $t: (k: string) => k },
          stubs: {
            "app-burn-modal": true,
            "app-burned-display": true,
            "app-clipboard-button": true,
            "app-qr-button": true,
            FilesDisplay: true,
            GrowArea: true,
          },
        },
        props: {
          secretId: "sec-bad-fragment-2",
          securePassword: "TruncatedBadKey",
        },
      });
      await wrapper2.find("button.btn-success").trigger("click");
      await vi.waitFor(() => {
        expect(wrapper2.find("#decryptionKeyInput").exists()).toBe(true);
      }, { timeout: 5000 });
      await wrapper2.find("#decryptionKeyInput").setValue("FullRightKey1!");
      await wrapper2.find("button.btn-success").trigger("click");
      await vi.waitFor(() => {
        expect(wrapper2.vm.$data.secret).toBe("one-phase-recovered");
      }, { timeout: 5000 });
      expect(fetchMock).toHaveBeenCalledTimes(2);
      wrapper2.unmount();
    } finally {
      window.URL.createObjectURL = origCreate;
      window.URL.revokeObjectURL = origRevoke;
    }
  });

  it("clears revealed secret and ciphertext cache when route props change in-place", async () => {
    const wrapper = mount(AppSecretDisplay, {
      global: {
        mocks: {
          $t: (key: string) => key,
        },
        stubs: {
          "app-burn-modal": true,
          "app-burned-display": true,
          "app-clipboard-button": true,
          "app-qr-button": true,
          FilesDisplay: true,
          GrowArea: true,
        },
      },
      props: {
        secretId: "sec-first-1",
        securePassword: "FirstPassword!",
      },
    });
    wrapper.vm.$data.fetchedCiphertext = new Uint8Array([1, 2, 3, 4]);
    wrapper.vm.$data.secret = "sensitive-text";
    wrapper.vm.$data.forceManualKeyEntry = true;
    wrapper.vm.$data.burned = true;

    await wrapper.setProps({ secretId: "sec-second-2", securePassword: "SecondPassword!" });
    expect(wrapper.vm.$data.fetchedCiphertext).toBeNull();
    expect(wrapper.vm.$data.secret).toBeNull();
    expect(wrapper.vm.$data.forceManualKeyEntry).toBe(false);
    expect(wrapper.vm.$data.burned).toBe(false);
    wrapper.unmount();
  });
});

describe("AppCreate component", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    resetAuthState();
  });

  it("checks write access, sanitizes custom banner HTML, and submits encrypted secret", async () => {
    const fetchMock = vi.fn(async (input: string) => {
      if (input === "/api/isWritable") {
        return { ok: true, status: 204 };
      }
      if (input.startsWith("/api/create")) {
        return {
          json: async () => ({
            expires_at: "2027-01-01T00:00:00Z",
            secret_id: "created-id-1",
          }),
          status: 201,
        };
      }
      return { ok: false, status: 404 };
    });
    vi.stubGlobal("fetch", fetchMock);

    const win = window as unknown as Record<string, unknown>;
    win.OTSCustomize = {
      acceptedFileTypes: ".txt",
      customBannerHTML: '<b>Notice</b><script>alert(1)</script><img src=x onerror=alert(2)>',
      disableFileAttachment: false,
      maxAttachmentSizeTotal: 1024,
      maxSecretReads: 3,
    };
    win.maxSecretExpire = 3600;

    const wrapper = mount(AppCreate, {
      global: {
        mocks: { $t: (k: string) => k },
        stubs: {
          FilesDisplay: true,
          GrowArea: {
            emits: ["update:modelValue"],
            props: ["modelValue"],
            template: '<textarea :value="modelValue" @input="$emit(\'update:modelValue\', $event.target.value)" />',
          },
        },
      },
    });

    try {
      await flushPromises();
      const banner = wrapper.find(".alert.alert-info");
      expect(banner.exists()).toBe(true);
      expect(banner.html()).toContain("<b>Notice</b>");
      expect(banner.html()).not.toContain("<script");
      expect(banner.html()).not.toContain("onerror");

      await wrapper.find("textarea").setValue("my create.vue unit test secret");
      await wrapper.find("form").trigger("submit.prevent");
      await vi.waitFor(() => {
        expect(wrapper.emitted("navigate")).toBeTruthy();
      }, { timeout: 5000 });

      const navEvents = wrapper.emitted("navigate");
      expect(navEvents).toBeDefined();
      expect((navEvents![0][0] as { path: string }).path).toBe("/display-secret-url");
      expect(fetchMock.mock.calls.some(([url]) => String(url).startsWith("/api/create/raw"))).toBe(true);
    } finally {
      wrapper.unmount();
      delete win.OTSCustomize;
      delete win.maxSecretExpire;
    }
  });

  it("renders segmented expiry pills when expiryChoices <= 5 and updates selection", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: true,
        status: 204,
      }),
    );

    const win = window as unknown as Record<string, unknown>;
    win.OTSCustomize = {
      disableFileAttachment: false,
      expiryChoices: [300, 3600],
      maxAttachmentSizeTotal: 1024,
      maxSecretReads: 3,
    };
    win.maxSecretExpire = 3600;

    const wrapper = mount(AppCreate, {
      global: {
        mocks: { $t: (k: string) => k },
        stubs: {
          FilesDisplay: true,
          GrowArea: true,
        },
      },
    });

    try {
      await flushPromises();
      expect(wrapper.find("select#createSecretExpiry").exists()).toBe(false);
      const pillGroup = wrapper.find("#createSecretExpiry");
      expect(pillGroup.exists()).toBe(true);
      const pills = pillGroup.findAll("button");
      expect(pills).toHaveLength(3); // default + 2 choices

      await pills[1].trigger("click");
      expect((wrapper.vm.$data as { selectedExpiry: string | null }).selectedExpiry).toBe("300");
      await pills[2].trigger("click");
      expect((wrapper.vm.$data as { selectedExpiry: string | null }).selectedExpiry).toBe("3600");
    } finally {
      wrapper.unmount();
      delete win.OTSCustomize;
      delete win.maxSecretExpire;
    }
  });

  it("renders lock overlay when local auth is required and unlocks after login modal submission", async () => {
    resetAuthState();
    authState.authRequired = true;
    authState.authProvider = "local";
    authState.authenticated = false;

    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/api/isWritable") {
        return Promise.resolve({
          ok: authState.authenticated,
          status: authState.authenticated ? 204 : 401,
        });
      }
      if (url === "/api/auth/login") {
        return Promise.resolve({
          json: () => Promise.resolve({
            status: "success",
            user: {
              email: "bob@example.com",
              groups: ["OTS-Creators"],
              provider: "local",
              username: "bob",
            },
          }),
          ok: true,
          status: 200,
        });
      }
      return Promise.resolve({ ok: true, status: 200 });
    });
    vi.stubGlobal("fetch", fetchMock);

    const createWrapper = mount(AppCreate, {
      global: {
        mocks: { $t: (k: string) => k },
        stubs: {
          FilesDisplay: true,
          GrowArea: {
            emits: ["update:modelValue"],
            props: ["modelValue"],
            template: '<textarea :value="modelValue" @input="$emit(\'update:modelValue\', $event.target.value)" />',
          },
        },
      },
    });
    const loginWrapper = mount(AppLoginModal);

    await flushPromises();
    expect(createWrapper.find("#otsAuthLockCard").exists()).toBe(true);
    expect(createWrapper.find("#createSecretData").exists()).toBe(false);

    await createWrapper.find("#otsLockSignInBtn").trigger("click");
    await flushPromises();
    expect(loginWrapper.find("#otsLoginModal").exists()).toBe(true);

    await loginWrapper.find("#loginUsername").setValue("bob");
    await loginWrapper.find("#loginPassword").setValue("ValidPass123!");
    await loginWrapper.find("form").trigger("submit.prevent");
    await flushPromises();

    expect(authState.authenticated).toBe(true);
    expect(authState.user?.username).toBe("bob");
    expect(loginWrapper.find("#otsLoginModal").exists()).toBe(false);
    expect(createWrapper.find("#otsAuthLockCard").exists()).toBe(false);
    expect(createWrapper.find("#createSecretData").exists()).toBe(true);

    // Typing a secret then signing out clears draft state and re-locks UI.
    await createWrapper.find("#createSecretData").setValue("sensitive-draft-text");
    authState.authenticated = false;
    await flushPromises();
    expect(createWrapper.find("#otsAuthLockCard").exists()).toBe(true);
    expect((createWrapper.vm.$data as { secret: string }).secret).toBe("");

    // Pressing Escape on login modal dismisses and clears username/password.
    await createWrapper.find("#otsLockSignInBtn").trigger("click");
    await loginWrapper.find("#loginUsername").setValue("bob");
    await loginWrapper.find("#otsLoginModal").trigger("keydown.esc");
    await flushPromises();
    expect(loginWrapper.find("#otsLoginModal").exists()).toBe(false);
    expect((loginWrapper.vm.$data as { username: string }).username).toBe("");

    loginWrapper.unmount();
    createWrapper.unmount();
    resetAuthState();
  });

  it("prevents initial form flash when /api/isWritable is public and shows 403 notice on RBAC denial", async () => {
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/api/settings") {
        return Promise.resolve({
          json: () => Promise.resolve({ authProvider: "local", authRequired: true }),
          ok: true,
          status: 200,
        });
      }
      if (url === "/api/auth/me") {
        return Promise.resolve({ ok: false, status: 401 });
      }
      if (url === "/api/isWritable") {
        return Promise.resolve({ ok: true, status: 204 });
      }
      if (url.startsWith("/api/create")) {
        return Promise.resolve({ ok: false, status: 403 });
      }
      return Promise.resolve({ ok: true, status: 200 });
    });
    vi.stubGlobal("fetch", fetchMock);

    const createWrapper = mount(AppCreate, {
      global: {
        mocks: { $t: (k: string) => k },
        stubs: {
          FilesDisplay: true,
          GrowArea: {
            emits: ["update:modelValue"],
            props: ["modelValue"],
            template: '<textarea :value="modelValue" @input="$emit(\'update:modelValue\', $event.target.value)" />',
          },
        },
      },
    });

    await flushPromises();
    expect(createWrapper.find("#otsAuthLockCard").exists()).toBe(true);
    expect(createWrapper.find("#createSecretData").exists()).toBe(false);

    // Simulate authenticated non-creator hitting 403 on submit -> renders #otsAuthForbiddenCard.
    authState.authenticated = true;
    await flushPromises();
    expect(createWrapper.find("#createSecretData").exists()).toBe(true);
    (createWrapper.vm.$data as { secret: string }).secret = "blocked-by-rbac";
    await createWrapper.find("form").trigger("submit.prevent");
    await vi.waitFor(() => {
      expect(createWrapper.find("#otsAuthForbiddenCard").exists()).toBe(true);
    }, { timeout: 5000 });

    createWrapper.unmount();
    resetAuthState();
  });

  it("renders OIDC SSO lock card and navbar sign-in/sign-out controls", async () => {
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/api/settings") {
        return Promise.resolve({
          json: () => Promise.resolve({ authProvider: "oidc", authRequired: true }),
          ok: true,
          status: 200,
        });
      }
      if (url === "/api/auth/me") {
        return Promise.resolve({ ok: false, status: 401 });
      }
      if (url === "/api/isWritable") {
        return Promise.resolve({
          ok: authState.authenticated,
          status: authState.authenticated ? 204 : 401,
        });
      }
      return Promise.resolve({ ok: true, status: 200 });
    });
    vi.stubGlobal("fetch", fetchMock);

    const navWrapper = mount(AppNavbar, {
      global: { mocks: { $i18n: { availableLocales: ["en"], locale: "en" }, $t: (k: string) => k } },
      props: { customize: { appTitle: "OTS", disableThemeSwitcher: true }, theme: "auto" },
    });
    const createWrapper = mount(AppCreate, {
      global: {
        mocks: { $t: (k: string) => k },
        stubs: { FilesDisplay: true, GrowArea: true },
      },
    });

    await flushPromises();
    expect(createWrapper.find("#otsAuthOIDCCard").exists()).toBe(true);
    expect(createWrapper.find("#otsOIDCSignInBtn").attributes("href")).toBe("/api/auth/oidc/login");
    expect(createWrapper.find("#otsAuthForwardCard").exists()).toBe(false);
    expect(navWrapper.find("#otsOIDCLoginBtn").attributes("href")).toBe("/api/auth/oidc/login");

    authState.authenticated = true;
    authState.user = { email: "oidc@example.com", groups: ["OTS-Creators"], provider: "oidc", username: "oidc-user" };
    await flushPromises();
    expect(navWrapper.find("#otsLogoutBtn").exists()).toBe(true);

    navWrapper.unmount();
    createWrapper.unmount();
    resetAuthState();
  });

  it("hides navbar auth controls until authState.checked and collapses mobile drawer on click", async () => {
    resetAuthState();
    authState.checked = false;
    authState.authRequired = true;
    authState.authProvider = "local";
    authState.authenticated = false;

    const navWrapper = mount(AppNavbar, {
      global: { mocks: { $i18n: { availableLocales: ["en"], locale: "en" }, $t: (k: string) => k } },
      props: { customize: { appTitle: "OTS", disableThemeSwitcher: true }, theme: "auto" },
    });

    try {
      // Suppresses uninitialized auth button flash before /api/settings finishes.
      expect(navWrapper.find("#otsLoginBtn").exists()).toBe(false);
      expect(navWrapper.find("#otsOIDCLoginBtn").exists()).toBe(false);
      expect(navWrapper.find("#otsLogoutBtn").exists()).toBe(false);

      authState.checked = true;
      await flushPromises();
      expect(navWrapper.find("#otsLoginBtn").exists()).toBe(true);

      // Expand mobile menu and verify clicking Sign In collapses drawer.
      await navWrapper.find("button.navbar-toggler").trigger("click");
      expect(navWrapper.find("#navbarSupportedContent").classes()).toContain("show");
      await navWrapper.find("#otsLoginBtn").trigger("click");
      expect(navWrapper.find("#navbarSupportedContent").classes()).not.toContain("show");

      // Expand mobile menu under OIDC and verify clicking OIDC Login collapses drawer.
      authState.authProvider = "oidc";
      await flushPromises();
      await navWrapper.find("button.navbar-toggler").trigger("click");
      expect(navWrapper.find("#navbarSupportedContent").classes()).toContain("show");
      await navWrapper.find("#otsOIDCLoginBtn").trigger("click");
      expect(navWrapper.find("#navbarSupportedContent").classes()).not.toContain("show");
    } finally {
      navWrapper.unmount();
      resetAuthState();
    }
  });

  it("handles opaqueredirect and 401 expiry for ForwardAuth/OIDC plus #otsForbiddenRetryBtn recovery", async () => {
    let isWritableMode: "401" | "403" | "204" | "opaqueredirect" = "opaqueredirect";
    let settingsProvider: "forwardauth" | "oidc" = "forwardauth";

    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/api/settings") {
        return Promise.resolve({
          json: () => Promise.resolve({ authProvider: settingsProvider, authRequired: true }),
          ok: true,
          status: 200,
        });
      }
      if (url === "/api/auth/me") {
        return Promise.resolve({
          json: () => Promise.resolve({
            authenticated: true,
            authorized: true,
            email: "sso@example.com",
            groups: ["OTS-Creators"],
            provider: settingsProvider,
            username: "sso-user",
          }),
          ok: true,
          status: 200,
        });
      }
      if (url === "/api/isWritable") {
        if (isWritableMode === "opaqueredirect") {
          return Promise.resolve({ ok: false, status: 0, type: "opaqueredirect" });
        }
        return Promise.resolve({
          ok: isWritableMode === "204",
          status: Number(isWritableMode),
        });
      }
      if (url.startsWith("/api/create")) {
        return Promise.resolve({ ok: false, status: 401 });
      }
      return Promise.resolve({ ok: true, status: 200 });
    });
    vi.stubGlobal("fetch", fetchMock);

    const forwardWrapper = mount(AppCreate, {
      global: {
        mocks: { $t: (k: string) => k },
        stubs: {
          FilesDisplay: true,
          GrowArea: {
            emits: ["update:modelValue"],
            props: ["modelValue"],
            template: '<textarea :value="modelValue" @input="$emit(\'update:modelValue\', $event.target.value)" />',
          },
        },
      },
    });

    try {
      await flushPromises();
      // Opaque proxy 302 redirect on /api/isWritable clears stale authenticated state cleanly -> #otsAuthForwardCard (not writeAccessError).
      expect(authState.authenticated).toBe(false);
      expect(authState.user).toBeNull();
      expect(forwardWrapper.find("#otsAuthForwardCard").exists()).toBe(true);

      // Simulate valid session then 401 on /api/create/raw while /api/isWritable stays 204 (ForwardAuth edge case):
      // watcher must NOT wipe writeDeniedStatus=401 back to form.
      isWritableMode = "204";
      authState.authenticated = true;
      await flushPromises();
      expect(forwardWrapper.find("#createSecretData").exists()).toBe(true);
      (forwardWrapper.vm.$data as { secret: string }).secret = "forwardauth-expired-submit";
      await forwardWrapper.find("form").trigger("submit.prevent");
      await vi.waitFor(() => {
        expect(forwardWrapper.find("#otsAuthForwardCard").exists()).toBe(true);
      }, { timeout: 5000 });
      expect(authState.authenticated).toBe(false);
      expect(forwardWrapper.emitted("error")?.[0]?.[0]).toContain("single sign-on session expired");

      // #otsForbiddenRetryBtn retries checkWriteAccess() and unlocks form when 403 -> 204.
      isWritableMode = "403";
      await (forwardWrapper.vm as unknown as { checkWriteAccess: () => Promise<void> }).checkWriteAccess();
      await flushPromises();
      expect(forwardWrapper.find("#otsAuthForbiddenCard").exists()).toBe(true);
      expect(forwardWrapper.find("#otsForbiddenRetryBtn").exists()).toBe(true);
      isWritableMode = "204";
      await forwardWrapper.find("#otsForbiddenRetryBtn").trigger("click");
      await flushPromises();
      expect(forwardWrapper.find("#createSecretData").exists()).toBe(true);
    } finally {
      forwardWrapper.unmount();
      resetAuthState();
    }

    // Verify OIDC 401 expiry during createSecret() shows #otsAuthOIDCCard and emits OIDC-specific message.
    settingsProvider = "oidc";
    isWritableMode = "204";
    const oidcWrapper = mount(AppCreate, {
      global: {
        mocks: { $t: (k: string) => k },
        stubs: {
          FilesDisplay: true,
          GrowArea: {
            emits: ["update:modelValue"],
            props: ["modelValue"],
            template: '<textarea :value="modelValue" @input="$emit(\'update:modelValue\', $event.target.value)" />',
          },
        },
      },
    });

    try {
      await flushPromises();
      expect(oidcWrapper.find("#createSecretData").exists()).toBe(true);
      (oidcWrapper.vm.$data as { secret: string }).secret = "oidc-expired-submit";
      await oidcWrapper.find("form").trigger("submit.prevent");
      await vi.waitFor(() => {
        expect(oidcWrapper.find("#otsAuthOIDCCard").exists()).toBe(true);
      }, { timeout: 5000 });
      expect(oidcWrapper.emitted("error")?.[0]?.[0]).toBe("Your SSO session expired. Please sign in again via SSO.");
    } finally {
      oidcWrapper.unmount();
      resetAuthState();
    }
  });
});

describe("Phase 9C Admin Console and Dual-Channel Server Email", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    resetAuthState();
  });

  it("gates /admin behind isAdmin and loads stats, users, audit log, and emergency purge", async () => {
    authState.checked = true;
    authState.authRequired = true;
    authState.authenticated = true;
    authState.isAdmin = false;

    const deniedWrapper = mount(AppAdmin);
    await flushPromises();
    expect(deniedWrapper.find("#otsAdminForbiddenCard").exists()).toBe(true);
    deniedWrapper.unmount();

    const fetchMock = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
      if (url === "/api/admin/stats") {
        return Promise.resolve({
          json: () => Promise.resolve({
            audit_enabled: true,
            rate_limit_create: 30,
            receipts_enabled: true,
            smtp_enabled: true,
            storage_backend: "redis",
            storage_bytes: 512,
            storage_healthy: true,
            stored_secrets_count: 2,
            uptime_seconds: 12,
            version: "v1.60.1",
            webhooks_enabled: true,
          }),
          ok: true,
          status: 200,
        });
      }
      if (url === "/api/admin/smtp/test" && init?.method === "POST") {
        return Promise.resolve({
          json: () => Promise.resolve({
            authenticated: false,
            host: "smtp.internal",
            port: 25,
            success: true,
            test_email_sent: true,
            tls_mode: "plaintext",
          }),
          ok: true,
          status: 200,
        });
      }
      if (url === "/api/admin/users") {
        return Promise.resolve({
          json: () => Promise.resolve({ count: 1, users: [{ disabled: false, provider: "local", username: "admin-u" }] }),
          ok: true,
          status: 200,
        });
      }
      if (url.startsWith("/api/admin/audit")) {
        return Promise.resolve({
          json: () => Promise.resolve({ count: 1, events: [{ access: { path: "/api/create", status_code: 201 }, actor: { user: "alice" }, event_id: "evt_1", event_type: "secret_created", resource: { redis_key_hash: "deadbeef" }, timestamp: "2026-12-02T10:00:00Z" }] }),
          ok: true,
          status: 200,
        });
      }
      if (url === "/api/admin/purge" && init?.method === "POST") {
        return Promise.resolve({
          json: () => Promise.resolve({ purged: true, redis_key_hash: "deadbeef", success: true }),
          ok: true,
          status: 200,
        });
      }
      return Promise.resolve({ ok: true, status: 200 });
    });
    vi.stubGlobal("fetch", fetchMock);

    authState.isAdmin = true;
    const adminWrapper = mount(AppAdmin);
    try {
      await flushPromises();
      expect(adminWrapper.text()).toContain("redis");
      expect(adminWrapper.text()).toContain("Healthy");

      await adminWrapper.find("#otsAdminTestSMTPRecipient").setValue("ops@example.com");
      await adminWrapper.find("form").trigger("submit.prevent");
      await flushPromises();
      expect(adminWrapper.find("#otsAdminSMTPTestResult").text()).toContain("smtp.internal:25");
      expect(adminWrapper.find("#otsAdminSMTPTestResult").text()).toContain("NO-AUTH subnet relay");

      await adminWrapper.find("#otsAdminTab-users").trigger("click");
      await flushPromises();
      expect(adminWrapper.text()).toContain("admin-u");

      await adminWrapper.find("#otsAdminTab-audit").trigger("click");
      await flushPromises();
      expect(adminWrapper.text()).toContain("secret_created");
      expect(adminWrapper.text()).toContain("deadbeef");

      await adminWrapper.find("#otsAdminTab-purge").trigger("click");
      await flushPromises();
      (adminWrapper.vm.$data as { purgeHash: string }).purgeHash = "deadbeef";
      await adminWrapper.find("form").trigger("submit.prevent");
      await flushPromises();
      expect(adminWrapper.text()).toContain("Secret purged cleanly");
    } finally {
      adminWrapper.unmount();
      resetAuthState();
    }
  });

  it("sends strictly secret_id without decryption key in Dual-Channel server email and checks receipt status", async () => {
    let sentEmailBody = "";
    const fetchMock = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
      if (url === "/api/notify/email") {
        sentEmailBody = String(init?.body || "");
        return Promise.resolve({
          json: () => Promise.resolve({ message: "dispatched", success: true }),
          ok: true,
          status: 200,
        });
      }
      if (url.startsWith("/api/receipt/status?token=")) {
        return Promise.resolve({
          json: () => Promise.resolve({ status: "revealed" }),
          ok: true,
          status: 200,
        });
      }
      return Promise.resolve({ ok: true, status: 200 });
    });
    vi.stubGlobal("fetch", fetchMock);

    authState.authenticated = true;
    authState.smtpNotificationsEnabled = true;

    const wrapper = mount(AppDisplayURL, {
      global: {
        mocks: { $t: (k: string) => k },
        stubs: {
          "app-burn-modal": true,
          "app-burned-display": true,
          "app-clipboard-button": true,
          "app-message-modal-button": true,
          "app-qr-button": true,
        },
      },
      props: {
        notifyToken: "signed.notify-token",
        receiptToken: "signed.receipt-token",
        secretId: "sec-channel1-only",
        securePassword: "DO_NOT_LEAK_THIS_KEY",
      },
    });
    try {
      // Phase 9D-3 defaults deliveryTab to 'split' with Email Ready badge when SMTP is available
      expect(wrapper.find("#otsDualChannelEmailInput").exists()).toBe(true);
      expect(wrapper.text()).toContain("Email Ready");

      await wrapper.find("#otsDualChannelEmailInput").setValue("bob@example.com");
      await wrapper.find("form").trigger("submit.prevent");
      await flushPromises();

      expect(sentEmailBody).toContain("sec-channel1-only");
      expect(sentEmailBody).toContain("signed.notify-token");
      expect(sentEmailBody).toContain("bob@example.com");
      expect(sentEmailBody).not.toContain("DO_NOT_LEAK_THIS_KEY");
      expect(wrapper.find("#otsSplitStep2Prompt").text()).toContain("bob@example.com");

      await wrapper.find("#otsRefreshReceiptStatusBtn").trigger("click");
      await flushPromises();
      expect(wrapper.text()).toContain("revealed");

      // Burned state and 401/502 error surfacing
      fetchMock.mockImplementationOnce(() => Promise.resolve({
        json: () => Promise.resolve({ error: "tracking-uuid-internal" }),
        ok: false,
        status: 502,
      }));
      await wrapper.find("#otsDualChannelEmailInput").setValue("bob@example.com");
      await wrapper.find("form").trigger("submit.prevent");
      await flushPromises();
      expect(wrapper.text()).toContain("SMTP relay rejected");
      expect(wrapper.text()).not.toContain("tracking-uuid-internal");

      fetchMock.mockImplementationOnce(() => Promise.resolve({
        json: () => Promise.resolve({ burned_at: "2026-12-03T01:02:03Z", status: "burned" }),
        ok: true,
        status: 200,
      }));
      await wrapper.find("#otsRefreshReceiptStatusBtn").trigger("click");
      await flushPromises();
      expect(wrapper.text()).toContain("burned");
      expect(wrapper.text()).toContain("Burned:");

      fetchMock.mockImplementationOnce(() => Promise.resolve({
        json: () => Promise.resolve({ error: "Invalid or expired receipt token" }),
        ok: false,
        status: 401,
      }));
      await wrapper.find("#otsRefreshReceiptStatusBtn").trigger("click");
      await flushPromises();
      expect(wrapper.text()).toContain("Invalid or expired receipt token");
    } finally {
      wrapper.unmount();
      resetAuthState();
    }
  });

  it("supports authless subnet-relay SMTP, RBAC gating, and Dual-Link modal dispatch + router notifyToken", async () => {
    const router = (await import("../../../src/router")).default;
    await router.push({
      path: "/display-secret-url",
      query: {
        notifyToken: "router.notify.tok",
        receiptToken: "router.receipt.tok",
        secretId: "sec-router-1",
        securePassword: "SECRET_KEY_NEVER_SENT",
      },
    });
    const matched = router.currentRoute.value.matched[0];
    const mappedProps = (matched.props as { default: (r: unknown) => Record<string, unknown> }).default(router.currentRoute.value);
    expect(mappedProps.notifyToken).toBe("router.notify.tok");

    // 1. Authless deployment (authRequired=false, authenticated=false, smtpNotificationsEnabled=true): Server Email enabled
    authState.authRequired = false;
    authState.authenticated = false;
    authState.smtpNotificationsEnabled = true;

    const AppMessageModalButton = (await import("../../../src/components/message-modal.vue")).default;
    let modalPayload = "";
    vi.stubGlobal("fetch", vi.fn().mockImplementation((_url: string, init?: RequestInit) => {
      modalPayload = String(init?.body || "");
      return Promise.resolve({ json: () => Promise.resolve({ success: true }), ok: true, status: 200 });
    }));

    const modalWrapper = mount(AppMessageModalButton, {
      global: { mocks: { $t: (k: string) => k } },
      props: {
        notifyToken: "router.notify.tok",
        secretIdProp: "sec-router-1",
        secretUrl: "https://vault.example.com/#sec-router-1|SECRET_KEY_NEVER_SENT",
        securePassword: "SECRET_KEY_NEVER_SENT",
        shortUrl: "https://vault.example.com/#sec-router-1",
      },
    });
    try {
      await modalWrapper.find("button.btn-success").trigger("click");
      await modalWrapper.findAll("button.nav-link")[1].trigger("click"); // dual-link tab
      expect(modalWrapper.find("#otsModalDualChannelEmailInput").exists()).toBe(true);

      await modalWrapper.find("#otsModalDualChannelEmailInput").setValue("alice@example.com");
      await modalWrapper.find("form").trigger("submit.prevent");
      await flushPromises();
      expect(modalPayload).toContain("sec-router-1");
      expect(modalPayload).toContain("router.notify.tok");
      expect(modalPayload).toContain("alice@example.com");
      expect(modalPayload).not.toContain("SECRET_KEY_NEVER_SENT");
    } finally {
      modalWrapper.unmount();
    }

    // 2. Authenticated user denied by RBAC (canSendEmail=false): hides Server Email controls
    authState.authRequired = true;
    authState.authenticated = true;
    authState.canSendEmail = false;
    const deniedWrapper = mount(AppDisplayURL, {
      global: {
        mocks: { $t: (k: string) => k },
        stubs: {
          "app-burn-modal": true,
          "app-burned-display": true,
          "app-clipboard-button": true,
          "app-message-modal-button": true,
          "app-qr-button": true,
        },
      },
      props: {
        secretId: "sec-denied",
        securePassword: "SECRET_KEY_NEVER_SENT",
      },
    });
    try {
      const splitBtn = deniedWrapper.findAll("button").find(b => b.text().includes("Split-Channel Delivery"));
      await splitBtn!.trigger("click");
      expect(deniedWrapper.find("#otsDualChannelEmailInput").exists()).toBe(false);
    } finally {
      deniedWrapper.unmount();
      resetAuthState();
    }
  });
});
