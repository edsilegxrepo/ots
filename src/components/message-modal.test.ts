import { flushPromises, mount } from '@vue/test-utils';
import { describe, expect, it, vi } from 'vitest';
import AppMessageModalButton from './message-modal.vue';

describe('AppMessageModalButton Component (UI Unit)', () => {
  const defaultProps = {
    secretUrl: 'http://ots.local.gd/#uuid-1234|passkey123',
    shortUrl: 'http://ots.local.gd/#uuid-1234',
    securePassword: 'passkey123',
    burnTime: '2026-12-31 23:59:59',
  };

  const globalMocks = {
    mocks: {
      $t: (msgKey: string) => msgKey,
    },
  };

  it('renders trigger button correctly', () => {
    const wrapper = mount(AppMessageModalButton, {
      props: defaultProps,
      global: globalMocks,
    });

    const triggerBtn = wrapper.find('button.btn-success');
    expect(triggerBtn.exists()).toBe(true);
    expect(wrapper.find('.modal').exists()).toBe(false);
  });

  it('opens modal on trigger button click', async () => {
    const wrapper = mount(AppMessageModalButton, {
      props: defaultProps,
      global: globalMocks,
    });

    const triggerBtn = wrapper.find('button.btn-success');
    await triggerBtn.trigger('click');

    expect(wrapper.find('.modal').exists()).toBe(true);
    expect(wrapper.find('.modal-title').text()).toContain('title-message-modal');
  });

  it('renders all 4 tabs and restricts mailto strictly to full-link and dual-link tabs', async () => {
    const wrapper = mount(AppMessageModalButton, {
      props: defaultProps,
      global: globalMocks,
    });

    await wrapper.find('button.btn-success').trigger('click');

    // 1. Full Link tab (Default) -> mailto allowed
    expect(wrapper.find('textarea').element.value).toContain('http://ots.local.gd/#uuid-1234|passkey123');
    expect(wrapper.find('a#otsOpenEmailClientBtn').exists()).toBe(true);

    // 2. Switch format to JSON
    const jsonRadio = wrapper.find('#fmtJSON');
    await jsonRadio.setValue();
    expect(wrapper.find('textarea').element.value).toContain('"type": "one_time_secret"');

    // 3. Switch tab to Dual (Link) -> mailto allowed
    const dualLinkNav = wrapper.findAll('button.nav-link')[1];
    await dualLinkNav.trigger('click');
    expect(wrapper.find('textarea').element.value).toContain('dual_channel_secret_link');
    expect(wrapper.find('a#otsOpenEmailClientBtn').exists()).toBe(true);

    // 4. Switch tab to Dual (Key) -> mailto hidden, channel guard notice rendered
    const dualKeyNav = wrapper.findAll('button.nav-link')[2];
    await dualKeyNav.trigger('click');
    expect(wrapper.find('textarea').element.value).toContain('dual_channel_decryption_key');
    expect(wrapper.find('#otsOpenEmailClientBtn').exists()).toBe(false);
    expect(wrapper.find('#otsMailtoChannelGuardNotice').exists()).toBe(true);

    // 5. Switch tab to Combined Chat -> mailto hidden, channel guard notice rendered
    const combinedNav = wrapper.findAll('button.nav-link')[3];
    await combinedNav.trigger('click');
    expect(wrapper.find('textarea').element.value).toContain('dual_channel_combined_notice');
    expect(wrapper.find('#otsOpenEmailClientBtn').exists()).toBe(false);
    expect(wrapper.find('#otsMailtoChannelGuardNotice').exists()).toBe(true);
  });

  it('falls back to full clipboard copy with inline alert when mailto URI exceeds 1,800 chars', async () => {
    const writeTextMock = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal('navigator', { clipboard: { writeText: writeTextMock } });

    const longPath = 'x'.repeat(1200);
    const wrapper = mount(AppMessageModalButton, {
      props: {
        ...defaultProps,
        secretUrl: `https://vault.example.com/${longPath}/#uuid-1234|passkey123`,
        shortUrl: `https://vault.example.com/${longPath}/#uuid-1234`,
      },
      global: globalMocks,
    });

    await wrapper.find('button.btn-success').trigger('click');
    expect(wrapper.find('a#otsOpenEmailClientBtn').exists()).toBe(false);

    const fallbackBtn = wrapper.find('button#otsOpenEmailClientBtn');
    expect(fallbackBtn.exists()).toBe(true);
    await fallbackBtn.trigger('click');
    await flushPromises();

    expect(writeTextMock).toHaveBeenCalledTimes(1);
    expect(writeTextMock.mock.calls[0][0]).toContain(longPath);
    expect(wrapper.find('#otsMailtoFallbackAlert').text()).toContain('1,800-character mailto link limit');
  });

  it('closes modal when close button is clicked', async () => {
    const wrapper = mount(AppMessageModalButton, {
      props: defaultProps,
      global: globalMocks,
    });

    await wrapper.find('button.btn-success').trigger('click');
    expect(wrapper.find('.modal').exists()).toBe(true);

    const closeBtn = wrapper.find('.modal-header button.btn-close');
    await closeBtn.trigger('click');
    expect(wrapper.find('.modal').exists()).toBe(false);
  });
});
