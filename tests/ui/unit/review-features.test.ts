import { beforeEach, describe, expect, it, vi } from "vitest";
import { flushPromises, mount } from "@vue/test-utils";
import { authState, resetAuthState } from "../../../src/auth";
import appCrypto from "../../../src/crypto";
import OTSMeta from "../../../src/ots-meta";
import router from "../../../src/router";

describe("App shell security & error handling (app.vue)", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    resetAuthState();
    (window as unknown as Record<string, unknown>).OTSCustomize = {
      appTitle: "OTS Vault",
      footerLinks: [
        { name: "Docs", url: "https://example.com/docs" },
        { name: "BadJS", url: "javascript:alert(1)" },
        { name: "BadData", url: "data:text/html,<script>alert(1)</script>" },
      ],
    };
    (window as unknown as Record<string, unknown>).version = "v1.60.4";
    (window as unknown as Record<string, unknown>).getThemeFromStorage = () => "light";
    (window as unknown as Record<string, unknown>).setTheme = () => {};
    (window as unknown as Record<string, unknown>).refreshTheme = () => {};
    (window as unknown as Record<string, unknown>).matchMedia = () =>
      ({ addEventListener: () => {}, matches: false }) as unknown as MediaQueryList;
  });

  it("filters unsafe footerLinks, renders safeError as plain text, catches malformed hashes, and flags missing Web Crypto", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        json: async () => ({ authRequired: false }),
        ok: true,
        status: 200,
      }),
    );
    const origSubtle = window.crypto.subtle;
    Object.defineProperty(window.crypto, "subtle", { configurable: true, value: undefined });

    const App = (await import("../../../src/app.vue")).default;
    await router.push("/");
    await router.isReady();

    try {
      const wrapper = mount(App, {
        global: {
          mocks: {
            $t: (key: string) => key,
            $tm: () => ["Rule 1", "Rule 2"],
          },
          plugins: [router],
          stubs: {
            AppLoginModal: true,
            AppNavbar: true,
          },
        },
      });
      await flushPromises();

      // Missing SubtleCrypto warns loudly
      expect(wrapper.find(".alert-danger").text()).toContain("alert-insecure-environment");

      // Footer only keeps safe https link, never javascript:/data:
      const footerHrefs = wrapper.findAll(".form-text a").map((a) => a.attributes("href"));
      expect(footerHrefs).toContain("https://example.com/docs");
      expect(footerHrefs).not.toContain("javascript:alert(1)");
      expect(footerHrefs).not.toContain("data:text/html,<script>alert(1)</script>");

      // safeError renders HTML payloads strictly as text
      (wrapper.vm as unknown as { displayError: (e: string) => void }).displayError("<img src=x onerror=alert(1)>");
      await wrapper.vm.$nextTick();
      expect(wrapper.find(".alert-danger").html()).not.toContain("<img");
      expect(wrapper.find(".alert-danger").text()).toContain("<img src=x onerror=alert(1)>");

      // Malformed %ZZ hash catches cleanly without throwing
      window.location.hash = "#bad%ZZseq";
      (wrapper.vm as unknown as { hashLoad: () => void }).hashLoad();
      await wrapper.vm.$nextTick();
      expect(wrapper.find(".alert-danger").text()).toContain("alert-something-went-wrong");

      // Explanation modal toggles open and closed
      wrapper.vm.$data.showExplanationModal = true;
      await wrapper.vm.$nextTick();
      expect(wrapper.find(".modal-body ul").text()).toContain("Rule 1");
      await wrapper.find(".modal-footer button").trigger("click");
      expect(wrapper.find(".modal-body").exists()).toBe(false);

      wrapper.unmount();
    } finally {
      window.location.hash = "";
      Object.defineProperty(window.crypto, "subtle", { configurable: true, value: origSubtle });
    }
  });
});

describe("AppNavbar locale selector & icon switching (navbar.vue)", () => {
  it("switches locales cleanly, guards missing getTheme, and switches dark/light brand icons", async () => {
    const AppNavbar = (await import("../../../src/components/navbar.vue")).default;
    const origGetTheme = (window as unknown as Record<string, unknown>).getTheme;
    delete (window as unknown as Record<string, unknown>).getTheme;

    try {
      const wrapper = mount(AppNavbar, {
        global: {
          mocks: {
            $i18n: { availableLocales: ["en", "de"], locale: "en" },
            $t: (k: string) => k,
          },
        },
        props: {
          customize: {
            appIcon: "/light-logo.svg",
            appIconDark: "/dark-logo.svg",
            appTitle: "OTS",
          },
          theme: "auto",
        },
      });

      // Missing window.getTheme falls back to light icon cleanly
      expect(wrapper.find("img.ots-brand-icon").attributes("src")).toBe("/light-logo.svg");

      // Switching theme prop to dark selects appIconDark
      await wrapper.setProps({ theme: "dark" });
      expect(wrapper.find("img.ots-brand-icon").attributes("src")).toBe("/dark-logo.svg");

      // Multi-locale dropdown updates i18n locale and cookie
      const select = wrapper.find('select[aria-label="Language"]');
      expect(select.exists()).toBe(true);
      await select.setValue("de");
      expect(wrapper.vm.$i18n.locale).toBe("de");
      expect(document.cookie).toContain("lang=de");
      wrapper.unmount();
    } finally {
      (window as unknown as Record<string, unknown>).getTheme = origGetTheme;
    }
  });
});

describe("AppAdmin CRUD, Audit Filter & 401 handling (admin.vue)", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    resetAuthState();
    authState.checked = true;
    authState.authenticated = true;
    authState.isAdmin = true;
  });

  it("handles saveUser, two-step deleteUser, auditEventFilter, empty purge validation, and 401 expiry", async () => {
    let deleteCalled = false;
    let savedBody = "";
    let auditURL = "";
    let trigger401 = false;

    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation((url: string, init?: RequestInit) => {
        if (trigger401) {
          return Promise.resolve({ json: () => Promise.resolve({ error: "expired" }), ok: false, status: 401 });
        }
        if (url === "/api/admin/stats") {
          return Promise.resolve({ json: () => Promise.resolve({ secret_count: 2 }), ok: true, status: 200 });
        }
        if (url === "/api/admin/users" && (!init?.method || init.method === "GET")) {
          return Promise.resolve({
            json: () => Promise.resolve({ users: [{ disabled: false, email: "alice@example.com", groups: ["OTS-Creators"], provider: "local", username: "alice" }] }),
            ok: true,
            status: 200,
          });
        }
        if (url === "/api/admin/users" && init.method === "POST") {
          savedBody = String(init.body || "");
          return Promise.resolve({ json: () => Promise.resolve({ success: true }), ok: true, status: 200 });
        }
        if (url === "/api/admin/users/alice" && init.method === "DELETE") {
          deleteCalled = true;
          return Promise.resolve({ json: () => Promise.resolve({ success: true }), ok: true, status: 200 });
        }
        if (url.startsWith("/api/admin/audit")) {
          auditURL = url;
          return Promise.resolve({ json: () => Promise.resolve({ events: [] }), ok: true, status: 200 });
        }
        return Promise.resolve({ json: () => Promise.resolve({}), ok: true, status: 200 });
      }),
    );

    const AppAdmin = (await import("../../../src/components/admin.vue")).default;
    const wrapper = mount(AppAdmin, { global: { mocks: { $t: (k: string) => k } } });
    await flushPromises();

    // Users tab: saveUser + Cancel/Confirm deleteUser
    await wrapper.find("#otsAdminTab-users").trigger("click");
    await flushPromises();
    await wrapper.find('input[placeholder="Username"]').setValue("charlie");
    await wrapper.find('input[placeholder="Password (required for new local)"]').setValue("StrongPass!9");
    await wrapper.find('input[placeholder="Groups (comma)"]').setValue("OTS-Creators, DevOps");
    await wrapper.find("#otsAdminSaveUserBtn").trigger("submit");
    await flushPromises();
    expect(savedBody).toContain('"username":"charlie"');
    expect(savedBody).toContain('"DevOps"');

    // Click Delete -> Cancel does not delete -> Delete -> Confirm executes DELETE
    await wrapper.find('button.btn-outline-danger').trigger("click");
    await wrapper.findAll("td button").find((b) => b.text().trim() === "Cancel")!.trigger("click");
    expect(deleteCalled).toBe(false);
    await wrapper.find('button.btn-outline-danger').trigger("click");
    await wrapper.findAll("td button").find((b) => b.text().trim() === "Confirm")!.trigger("click");
    await flushPromises();
    expect(deleteCalled).toBe(true);

    // Audit tab filter query parameter
    await wrapper.find("#otsAdminTab-audit").trigger("click");
    await flushPromises();
    await wrapper.find("#otsAdminTab-audit").trigger("click");
    wrapper.vm.$data.auditEventFilter = "auth_failure";
    await (wrapper.vm as unknown as { loadAudit: () => Promise<void> }).loadAudit();
    expect(auditURL).toContain("event_type=auth_failure");

    // Purge tab empty-input validation & 401 session reset
    await wrapper.find("#otsAdminTab-purge").trigger("click");
    await (wrapper.vm as unknown as { runPurge: () => Promise<void> }).runPurge();
    expect(wrapper.find(".alert-danger").text()).toContain("Provide either redis_key_hash or secret_id");

    trigger401 = true;
    await (wrapper.vm as unknown as { loadStats: () => Promise<void> }).loadStats();
    expect(authState.authenticated).toBe(false);
    expect(authState.isAdmin).toBe(false);
    wrapper.unmount();
  });
});

describe("AppCreate validation, error recovery & receipt wiring (create.vue)", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    resetAuthState();
    (window as unknown as Record<string, unknown>).OTSCustomize = {
      acceptedFileTypes: "image/*,.txt,.md,.pdf,.json,.yaml,.csv",
      disableExpiryOverride: false,
      disableFileAttachment: false,
      disableReusabilityOverride: false,
      expiryChoices: [{ text: "1h", value: 3600 }],
      maxAttachmentSizeTotal: 1024,
      maxSecretReads: 8,
      maxSecretSize: 1024,
    };
  });

  it("handles transient isWritable failure + Retry, MIME wildcards, quota alerts, >5 reads input, Ctrl+Enter, and createRunning reset", async () => {
    let failWritable = true;
    let fetchURL = "";
    const navigateSpy = vi.fn();

    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation((url: string) => {
        if (url === "/api/isWritable") {
          if (failWritable) {
            return Promise.reject(new Error("offline"));
          }
          return Promise.resolve({ ok: true, status: 204 });
        }
        if (url === "/api/settings") {
          return Promise.resolve({ json: () => Promise.resolve({ receiptsEnabled: true }), ok: true, status: 200 });
        }
        if (url.startsWith("/api/create/raw")) {
          fetchURL = url;
          return Promise.resolve({ json: () => Promise.resolve({ error: "payload too large" }), ok: false, status: 413 });
        }
        return Promise.resolve({ ok: true, status: 200 });
      }),
    );

    const AppCreate = (await import("../../../src/components/create.vue")).default;
    const wrapper = mount(AppCreate, {
      global: {
        mocks: { $t: (k: string) => k },
        stubs: { AppMessageModal: true, FilesDisplay: true },
      },
    });
    await flushPromises();

    // Transient /api/isWritable network error shows Retry card
    expect(wrapper.text()).toContain("Connection Unavailable");
    failWritable = false;
    await wrapper.find("button.btn-outline-secondary").trigger("click");
    await flushPromises();
    expect(wrapper.find("#createSecretData").exists()).toBe(true);

    // Collapsible extensions (>5 extensions) & numeric maxSecretReads > 5 input
    expect(wrapper.find("details summary").text()).toContain("7 types");
    expect(wrapper.find("#createSecretReads").exists()).toBe(true);

    // Watch receipt switch renders when receiptsEnabled=true and wires into URL query
    authState.receiptsEnabled = true;
    await wrapper.vm.$nextTick();
    await wrapper.find("#createWatchReceipt").setValue(true);

    // Accepted MIME wildcard image/* vs rejected .exe file
    const badFile = new File(["mz"], "malware.exe", { type: "application/x-msdownload" });
    const imgFile = new File(["png"], "photo.png", { type: "image/png" });
    expect((wrapper.vm as unknown as { isAcceptedBy: (f: File, p: string) => boolean }).isAcceptedBy(imgFile, "image/*")).toBe(true);
    expect((wrapper.vm as unknown as { isAcceptedBy: (f: File, p: string) => boolean }).isAcceptedBy(badFile, "image/*,.txt")).toBe(false);

    // handleDropFiles + deleteFile + maxFileSizeExceeded
    (window as unknown as { DataTransfer?: unknown }).DataTransfer = undefined;
    (wrapper.vm as unknown as { handleDropFiles: (e: unknown) => void }).handleDropFiles({
      dataTransfer: { files: [badFile] },
    });
    await wrapper.vm.$nextTick();
    expect(wrapper.text()).toContain("text-invalid-files-selected");
    const bigTxt = new File(["x".repeat(2048)], "big.txt", { type: "text/plain" });
    const addedId = (() => {
      (wrapper.vm as unknown as { appendFiles: (f: File[]) => void }).appendFiles([bigTxt]);
      return wrapper.vm.$data.attachedFiles[wrapper.vm.$data.attachedFiles.length - 1].id;
    })();
    await wrapper.vm.$nextTick();
    expect((wrapper.vm as unknown as { maxFileSizeExceeded: boolean }).maxFileSizeExceeded).toBe(true);
    (wrapper.vm as unknown as { deleteFile: (id: string) => void }).deleteFile(addedId);
    // Remove bad file too so createSecret can run
    wrapper.vm.$data.attachedFiles = [];
    (wrapper.vm as unknown as { updateFileMeta: () => void }).updateFileMeta();
    await wrapper.vm.$nextTick();

    // Ctrl+Enter submits secret, sets ?receipt=true, and 413 error resets createRunning=false cleanly
    await wrapper.setData({ secret: "hello-ctrl-enter" });
    await wrapper.find("#createSecretData").trigger("keydown.ctrl.enter");
    await vi.waitFor(() => {
      expect(fetchURL).toContain("receipt=true");
      expect(wrapper.vm.$data.createRunning).toBe(false);
    }, { timeout: 5000 });
    expect(navigateSpy).not.toHaveBeenCalled();

    wrapper.unmount();
  });
});

describe("AppSecretDisplay & AppMessageModalButton remaining controls", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    resetAuthState();
  });

  it("supports decryptionKey toggle, @keyup.enter, receiver confirmBurnSecret + burn error, 500 error recovery, HTML/JSON note toggle, and file-only secret", async () => {
    const richMeta = new OTSMeta();
    richMeta.secret = "";
    richMeta.message = '{"a":1}';
    richMeta.messageFormat = "json";
    richMeta.files.push(new File(["AB"], "only.bin", { type: "application/octet-stream" }));
    const encoded = await richMeta.serializeBytes();
    const cipher = await appCrypto.encBytes(encoded, "KeyPass!23");

    let burnOK = false;
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation((url: string) => {
        if (url.startsWith("/api/get/")) {
          return Promise.resolve({
            arrayBuffer: async () => cipher.slice().buffer,
            headers: { get: (h: string) => (h.toLowerCase() === "x-reads-remaining" ? "2" : "application/octet-stream") },
            ok: true,
            status: 200,
          });
        }
        if (url.startsWith("/api/burn/")) {
          if (!burnOK) {
            return Promise.resolve({ json: async () => ({}), ok: false, status: 500 });
          }
          return Promise.resolve({ json: async () => ({ success: true }), ok: true, status: 200 });
        }
        return Promise.resolve({ ok: true, status: 200 });
      }),
    );

    const AppSecretDisplay = (await import("../../../src/components/secret-display.vue")).default;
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
      props: { secretId: "sec-review-1" },
    });

    const input = wrapper.find("#decryptionKeyInput");
    expect(input.attributes("type")).toBe("password");
    await wrapper.find('button[title="Show decryption key"]').trigger("click");
    expect(input.attributes("type")).toBe("text");

    await input.setValue("KeyPass!23");
    await input.trigger("keyup.enter");
    await vi.waitFor(() => {
      expect(wrapper.vm.$data.files.length).toBe(1);
    }, { timeout: 5000 });

    // File-only reveal (secret === "") renders JSON senderNote & remaining-read burn banner
    expect(wrapper.find(".card-body pre").text()).toContain('"a": 1');
    expect(wrapper.vm.$data.readsRemaining).toBe(2);

    // Failed burn emits error and keeps secret active; succeeded burn sets burned=true
    (wrapper.vm as unknown as { confirmBurnSecret: () => void }).confirmBurnSecret();
    await flushPromises();
    expect(wrapper.emitted("error")?.map((e) => e[0])).toContain("alert-something-went-wrong");
    burnOK = true;
    (wrapper.vm as unknown as { confirmBurnSecret: () => void }).confirmBurnSecret();
    await flushPromises();
    expect(wrapper.vm.$data.burned).toBe(true);

    // Network error during reveal resets secretLoading and emits error
    await wrapper.setProps({ secretId: "sec-review-neterr" });
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("boom")));
    await wrapper.find("#decryptionKeyInput").setValue("AnyKey");
    await wrapper.find("button.btn-success").trigger("click");
    await flushPromises();
    expect(wrapper.vm.$data.secretLoading).toBe(false);

    // Raw Source toggle in HTML note mode + target=_blank rel hardening
    await wrapper.setData({
      burned: false,
      secret: "txt",
      senderMessageFormat: "html",
      senderNote: '<a href="https://example.com" target="_blank">Link</a>',
    });
    const linkEl = wrapper.find(".formatted-note-content a");
    expect(linkEl.attributes("rel")).toBe("noopener noreferrer");
    await wrapper.find('button.btn-outline-info').trigger("click");
    expect(wrapper.find(".card-body pre").text()).toContain('target="_blank"');
    wrapper.unmount();
  });

  it("supports Show Code toggle and Copy Formatted HTML in message-modal.vue", async () => {
    const writeTextMock = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { clipboard: { writeText: writeTextMock } });

    const AppMessageModalButton = (await import("../../../src/components/message-modal.vue")).default;
    const wrapper = mount(AppMessageModalButton, {
      global: { mocks: { $t: (k: string) => k } },
      props: {
        secretUrl: "https://vault.example.com/#id1|key1",
        securePassword: "key1",
        shortUrl: "https://vault.example.com/#id1",
      },
    });
    await wrapper.find("button.btn-success").trigger("click");
    await wrapper.find("#fmtHTML").setValue(true);
    await wrapper.vm.$nextTick();
    await wrapper.findAll("button").find((b) => b.text().includes("Show Code"))!.trigger("click");
    expect((wrapper.find("textarea").element as HTMLTextAreaElement).value).toContain("vault.example.com");

    await wrapper.findAll("button").find((b) => b.text().includes("Copy Formatted HTML"))!.trigger("click");
    await flushPromises();
    expect(writeTextMock).toHaveBeenCalledTimes(1);
    wrapper.unmount();
  });
});
