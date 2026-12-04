import { describe, expect, it } from "vitest";
import { mount } from "@vue/test-utils";
import GrowArea from "../../../src/components/growarea.vue";
import AppMessageModalButton from "../../../src/components/message-modal.vue";
import {
  escapeHTML,
  isSafeURL,
  sanitizeArchiveFilename,
  sanitizeURL,
} from "../../../src/helpers";

describe("Frontend security helpers & Phase 1.5 fixes", () => {
  it("validates and sanitizes URLs against javascript/data injection", () => {
    expect(isSafeURL("https://example.com/secret#123")).toBe(true);
    expect(isSafeURL("http://localhost:8080/")).toBe(true);
    expect(isSafeURL("/privacy")).toBe(true);

    expect(isSafeURL("javascript:alert(1)")).toBe(false);
    expect(isSafeURL("  JaVaScRiPt:alert(1)")).toBe(false);
    expect(isSafeURL("data:text/html,<script>alert(1)</script>")).toBe(false);
    expect(isSafeURL("//evil.example/redirect")).toBe(false);
    expect(sanitizeURL("javascript:alert(1)")).toBe("#");
    expect(sanitizeURL(" https://ots.example/abc ")).toBe("https://ots.example/abc");
  });

  it("escapes HTML metacharacters", () => {
    expect(escapeHTML(`<img src=x onerror="alert('xss')">`)).toBe(
      "&lt;img src=x onerror=&quot;alert(&#39;xss&#39;)&quot;&gt;",
    );
  });

  it("strips traversal segments and prevents SHA256SUMS overwrite in ZIP filenames", () => {
    const used = new Set<string>(["note.txt"]);
    expect(sanitizeArchiveFilename("../../.ssh/authorized_keys", 0, used)).toBe("authorized_keys");
    expect(sanitizeArchiveFilename("..\\..\\Windows\\win.ini", 1, used)).toBe("win.ini");
    expect(sanitizeArchiveFilename("C:evil.bat", 2, used)).toBe("evil.bat");
    expect(sanitizeArchiveFilename("..", 3, used)).toBe("attachment-4");
    expect(sanitizeArchiveFilename("SHA256SUMS", 4, used)).toBe("attachment-5");
    expect(sanitizeArchiveFilename("dir/note.txt", 5, used)).toBe("2-note.txt");
  });

  it("supports Vue 3 v-model (modelValue + update:modelValue) on GrowArea", async () => {
    const wrapper = mount(GrowArea, {
      props: { modelValue: "initial secret" },
    });

    const textarea = wrapper.find("textarea");
    expect((textarea.element as HTMLTextAreaElement).value).toBe("initial secret");

    await textarea.setValue("updated secret");
    expect(wrapper.emitted("update:modelValue")).toBeTruthy();
    expect(wrapper.emitted("update:modelValue")?.[0]).toEqual(["updated secret"]);

    await wrapper.setProps({ modelValue: "" });
    expect((textarea.element as HTMLTextAreaElement).value).toBe("");
  });

  it("neutralizes HTML and URL injection in AppMessageModalButton previews", async () => {
    const wrapper = mount(AppMessageModalButton, {
      global: {
        mocks: {
          $t: (key: string) => key,
        },
      },
      props: {
        burnTime: `<img src=x onerror=alert(1)>`,
        secretUrl: `javascript:alert(1)#deadbeef`,
        securePassword: `<script>alert(2)</script>`,
        shortUrl: `javascript:alert(3)`,
      },
    });

    await wrapper.find("button").trigger("click");
    // Select HTML format radio button
    const htmlRadio = wrapper.find("#fmtHTML");
    expect(htmlRadio.exists()).toBe(true);
    await htmlRadio.setValue();

    const preview = wrapper.find("#preview-tab1");
    expect(preview.exists()).toBe(true);
    expect(preview.html()).not.toContain("<img");
    expect(preview.html()).not.toContain("<script");
    expect(preview.find("a").attributes("href")).toBe("#");

    // Verify mailto button is only present on full-link / dual-link and suppressed on dual-key
    expect(wrapper.find("#otsOpenEmailClientBtn").exists()).toBe(true);
    await wrapper.findAll("button.nav-link")[2].trigger("click");
    expect(wrapper.find("#otsOpenEmailClientBtn").exists()).toBe(false);
  });

  it("handles malformed URI encoding and '=' inside cookies cleanly in i18n parser", async () => {
    const { parseCookieString } = await import("../../../src/i18n");
    const parsed = parseCookieString("bad=%ZZ; token=abc=def==; lang=fr");
    expect(parsed.bad).toBe("%ZZ");
    expect(parsed.token).toBe("abc=def==");
    expect(parsed.lang).toBe("fr");
  });

  it("escapes HTML in Markdown sender notes and revokes blob URLs on unmount in SecretDisplay", async () => {
    const origCreate = window.URL.createObjectURL;
    const origRevoke = window.URL.revokeObjectURL;
    const revoked: string[] = [];
    window.URL.createObjectURL = () => "blob:mock-secret-url";
    window.URL.revokeObjectURL = (url: string) => {
      revoked.push(url);
    };

    try {
      const SecretDisplay = (await import("../../../src/components/secret-display.vue")).default;
      const wrapper = mount(SecretDisplay, {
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
          secretId: "deadbeef",
        },
      });

      await wrapper.setData({
        secret: "revealed",
        senderMessageFormat: "md",
        senderNote: "**bold** <script>xss</script> <img src=x>",
      });

      const rendered = wrapper.find(".formatted-note-content").html();
      expect(rendered).toContain("<strong>bold</strong>");
      expect(rendered).not.toContain("<script>");
      expect(rendered).not.toContain("<img");

      wrapper.unmount();
      expect(revoked).toContain("blob:mock-secret-url");
    } finally {
      window.URL.createObjectURL = origCreate;
      window.URL.revokeObjectURL = origRevoke;
    }
  });
});
