import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { DOMWrapper, flushPromises, mount, type VueWrapper } from '@vue/test-utils';
import Antd, { message } from 'ant-design-vue';
import { toRaw } from 'vue';
import { createMemoryHistory, createRouter, RouterView } from 'vue-router';
import PageView from '../../prototype/src/views/PageView.vue';
import { blockingPolicies, blockingSettings } from '../../prototype/src/composables/connectionBlocking';
import { automationDraft, playbookRuns } from '../../prototype/src/composables/playbookPreview';
import { click } from './fixtures';

const initialDraft = automationDraft.value;
const initialRuns = structuredClone(toRaw(playbookRuns.value));
const initialSettings = { gateway: { ...blockingSettings.gateway }, bypass: { ...blockingSettings.bypass } };
const initialPolicies = blockingPolicies.map(record => ({ ...record }));
let app: VueWrapper;

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('合成原型不得发出网络请求')));
});
afterEach(() => {
  app?.unmount();
  message.destroy();
  Object.assign(blockingSettings.gateway, initialSettings.gateway);
  Object.assign(blockingSettings.bypass, initialSettings.bypass);
  blockingPolicies.splice(0, blockingPolicies.length, ...initialPolicies.map(record => ({ ...record })));
  automationDraft.value = initialDraft;
  playbookRuns.value = structuredClone(initialRuns);
  const fetch = vi.mocked(globalThis.fetch);
  vi.unstubAllGlobals();
  expect(fetch).not.toHaveBeenCalled();
});

async function open(path: string) {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/response/gateway-blocks', component: PageView, meta: { previewPage: 'bypass-blocking' } },
      { path: '/response/playbooks', component: PageView, meta: { previewPage: 'playbooks' } },
      { path: '/response/playbook-runs', component: PageView, meta: { previewPage: 'playbook-runs' } },
      { path: '/page/:id', component: PageView },
    ],
  });
  await router.push(path);
  await router.isReady();
  app = mount(RouterView, { attachTo: document.body, global: { plugins: [Antd, router] } });
  await flushPromises();
  return router;
}
const row = (id: string) => app.get(`tr[data-row-key="${id}"]`);
function modal(title: string) {
  const dialogs = new DOMWrapper(document.body).findAll('.ant-modal-wrap:not([style*="display: none"])');
  const dialog = dialogs.find(
    item => item.find('.ant-modal-title').exists() && item.get('.ant-modal-title').text() === title,
  );
  expect(dialog, `页面应显示 ${title}`).toBeDefined();
  return dialog!;
}

async function selectOption(id: string, label: string) {
  const select = app.get(`#${id}`).element.closest('.ant-select')!;
  await new DOMWrapper(select).get('.ant-select-selector').trigger('mousedown');
  const items = new DOMWrapper(document.body).findAll(
    '.ant-select-dropdown:not(.ant-select-dropdown-hidden) .ant-select-item-option',
  );
  const option = items.find(item => item.text().trim() === label);
  expect(option, `下拉列表应提供 ${label}`).toBeDefined();
  await option!.trigger('click');
  await flushPromises();
}

describe('连接阻断交互原型', () => {
  it('按通道筛选，并分别显示执行回执与流量观察', async () => {
    const router = await open('/response/gateway-blocks');
    expect(app.get('h1').text()).toBe('连接阻断');
    expect(row('BLK-004').text()).toContain('受控网关');
    expect(row('BLK-003').text()).toContain('旁路 RST 注入');
    await click('旁路RST注入', app.element);
    expect(app.find('tr[data-row-key="BLK-004"]').exists()).toBe(false);
    await click('详情', row('BLK-003').element);
    const detail = modal('连接阻断详情').text();
    expect(detail).toContain('执行回执 已完成');
    expect(detail).toContain('流量观察 结果未知');
    expect(detail).toContain('后续动作未执行');
    await router.push('/response/gateway-blocks?state=empty');
    await flushPromises();
    expect(app.text()).toContain('暂无阻断记录');
  });

  it('从记录进入设置，分别保存通道参数与授权策略', async () => {
    const router = await open('/response/gateway-blocks');
    await app.get('a[href="/page/system-settings?section=bypass"]').trigger('click');
    await flushPromises();
    expect(router.currentRoute.value.query.section).toBe('bypass');
    expect(app.find('section[aria-label="连接阻断"]').exists()).toBe(true);
    expect(row('BP-001').text()).toContain('业务入口保护');
    await click('旁路RST注入', app.element);
    expect(app.find('tr[data-row-key="BP-001"]').exists()).toBe(false);
    await app.get('#blocking-enabled').trigger('click');
    await app.get('#blocking-limit').setValue('12');
    await app.get('#blocking-limit').trigger('blur');
    await click('保存参数', app.element);
    expect(blockingSettings.gateway).toEqual(initialSettings.gateway);
    expect(blockingSettings.bypass).toEqual({ enabled: true, limit: 12 });
    await click('新建策略', app.element);
    const editor = modal('新建阻断策略');
    await editor.get('#blocking-policy-name').setValue('办公应用复核');
    expect(editor.get('.ant-modal-footer .ant-btn-primary').attributes('disabled')).toBeDefined();
    await editor.get('input[type="checkbox"]').setValue(true);
    await click('保存策略', editor.element);
    expect(row('BP-003').text()).toContain('办公应用复核');
    await click('停用', row('BP-003').element);
    expect(row('BP-003').get('.status-tag').text()).toBe('停用');
    await click('受控网关', app.element);
    expect(app.find('tr[data-row-key="BP-003"]').exists()).toBe(false);
    await router.push('/response/gateway-blocks');
    await flushPromises();
    expect(app.get('.channels').text()).toContain('旁路 RST 注入启用');
  });
});

describe('自动编排交互原型', () => {
  it('校验数字及确认角色，保存触发条件和分支，保留人工编排入口', async () => {
    await open('/response/playbooks');
    const advance = (text: string) =>
      app
        .findAll('.stage')
        .find(item => item.text().includes(text))!
        .trigger('click');
    expect(app.find('#auto-asset-group').exists()).toBe(true);
    await app.get('#auto-confidence').setValue('90.5');
    await click('校验', app.element);
    expect(app.get('.ant-alert-error').text()).toContain('置信度下限');
    await app.get('#auto-confidence').setValue('92');
    await advance('保护名单与分支');
    await selectOption('auto-branch', '结束并记录');
    expect(app.get('.branch-summary').text()).toContain('结束并记录');
    await advance('多人顺序确认');
    await selectOption('auto-second-role', '安全分析员');
    await click('保存草稿', app.element);
    expect(app.get('.ant-alert-error').text()).toContain('两级确认须使用不同角色');
    expect(automationDraft.value).toBe(initialDraft);
    await selectOption('auto-second-role', '租户管理员');
    await selectOption('auto-timeout-branch', '转人工复核');
    await advance('取消后的补偿');
    expect(app.text()).toContain('反向顺序补偿');
    await click('保存草稿', app.element);
    expect(automationDraft.value).toMatchObject({
      confidence: 92,
      unmatchedBranch: '结束并记录',
      secondRole: '租户管理员',
      timeoutBranch: '转人工复核',
    });
    await click('人工编排', app.element);
    expect(app.text()).toContain('查看演练路径');
    await click('自动编排', app.element);
    expect(app.get<HTMLInputElement>('#auto-confidence').element.value).toBe('92');
  });

  it('区分自动和人工记录，并把已取消与补偿结果分别显示', async () => {
    const router = await open('/response/playbooks');
    await click('运行记录', app.element);
    expect(router.currentRoute.value.path).toBe('/response/playbook-runs');
    await click('自动运行', app.element);
    expect(app.find('tr[data-row-key="RUN-101"]').exists()).toBe(false);
    await click('详情', row('RUN-103').element);
    const detail = modal('运行详情').text();
    expect(detail).toContain('已发布修订 3');
    expect(detail).toContain('已取消');
    expect(detail).toContain('补偿记录');
    expect(detail).toContain('结果未知');
    expect(detail).toContain('缺少解除回读');
  });

  it('演练依次解锁两个确认步骤，自动记录的驳回不执行受控动作', async () => {
    const router = await open('/response/playbook-runs');
    await click('创建演练实例', app.element);
    const creator = modal('创建演练实例');
    await creator.get('#run-exercise-source').setValue('值班交接演练');
    await click('创建演练', creator.element);
    await router.push('/response/playbooks');
    await flushPromises();
    expect(app.get('h1').text()).toBe('响应剧本');
    await router.push('/response/playbook-runs');
    await flushPromises();
    expect(row('RUN-106').text()).toContain('等待第一人确认');
    await click('详情', row('RUN-106').element);
    const detail = modal('运行详情');
    const reviews = () => detail.findAll('.run-reviews li');
    expect(reviews()).toHaveLength(2);
    expect(reviews()[0]!.text()).toContain('待确认');
    expect(reviews()[1]!.text()).toContain('未执行');
    await click('确认当前步骤', detail.element);
    expect(reviews()[0]!.text()).toContain('已确认');
    expect(reviews()[1]!.text()).toContain('待确认');
    await click('确认当前步骤', detail.element);
    expect(detail.text()).toContain('已完成');
    expect(detail.text()).toContain('演练未执行受控动作');
    await detail.get('button.ant-modal-close').trigger('click');
    await click('自动运行', app.element);
    await click('详情', row('RUN-105').element);
    const auto = modal('运行详情');
    await click('驳回', auto.element);
    expect(row('RUN-105').text()).toContain('已驳回');
    expect(auto.text()).toContain('确认被驳回，未执行受控动作');
  });
});
