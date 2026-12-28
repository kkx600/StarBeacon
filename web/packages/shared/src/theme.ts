import { theme } from 'ant-design-vue';
import type { ThemeConfig } from 'ant-design-vue/es/config-provider/context';

// 浅色取值。深色主题落地时在同一结构下再提供一组取值，变量名不带明暗含义。
// 基础色交给组件库算法派生悬停、按下等交互状态。
export const componentSeeds = {
  colorPrimary: '#2563eb',
  colorSuccess: '#16a34a',
  colorWarning: '#e8890c',
  colorError: '#d92d30',
  colorInfo: '#2563eb',
} as const;
export const componentColors = theme.defaultAlgorithm({ ...theme.defaultSeed, ...componentSeeds });

// 提示类表面不取算法派生值，四类提示与业务标签共用同一组浅底。
export const componentSurfaces = {
  colorInfoBg: '#eff5ff',
  colorInfoBorder: '#cfdffc',
  colorSuccessBg: '#e8f7ee',
  colorSuccessBorder: '#b7e2c6',
  colorWarningBg: '#fff5e0',
  colorWarningBorder: '#f6d79a',
  colorErrorBg: '#fdecec',
  colorErrorBorder: '#f6c4c4',
} as const;

// 业务语义文字显式指定，保证在白底和对应浅底上的对比度不低于 4.5:1。
export const palette = {
  primary: componentColors.colorPrimary,
  primaryHover: componentColors.colorPrimaryHover,
  primaryActive: componentColors.colorPrimaryActive,
  action: componentColors.colorPrimary,
  actionHover: '#1d4ed8',
  actionActive: componentColors.colorPrimaryActive,
  link: componentColors.colorPrimary,
  surface: '#ffffff',
  workspace: '#f3f6fb',
  line: '#e2e8f1',
  controlBorder: '#cdd6e4',
  controlHover: componentColors.colorPrimaryHover,
  controlDisabled: '#f3f6fa',
  textDisabled: '#7f8ba0',
  scrollbar: '#cad3e0',
  text: '#162033',
  muted: '#56637a',
  textPlaceholder: '#687489',
  fieldLabel: '#4a5770',
  recordText: '#1f2b40',
  tableHeader: '#f6f9fd',
  rowHover: '#f2f7ff',
  navSelected: '#e9f1ff',
  tabSelected: '#e9f1ff',
  selectionSurface: componentColors.colorPrimaryBg,
  selectionText: componentColors.colorPrimaryTextActive,
  success: '#14783a',
  successDot: componentColors.colorSuccess,
  warning: '#985300',
  warningDot: componentColors.colorWarning,
  danger: '#c62828',
  dangerDot: componentColors.colorError,
  // “严重”用实底，与“高危”的浅底标签区分。
  critical: '#b3201b',
  criticalText: '#ffffff',
  // 低危只用于图形与标签圆点，深浅低于主色。
  lowDot: '#5b8def',
  statusSurface: '#edf1f7',
  statusText: '#4a5770',
  successSurface: componentSurfaces.colorSuccessBg,
  warningSurface: componentSurfaces.colorWarningBg,
  dangerSurface: componentSurfaces.colorErrorBg,
  infoSurface: componentSurfaces.colorInfoBg,
  infoText: '#162033',
  infoDot: componentColors.colorInfo,
  // “运行中”一类状态的标签：主色文字配极浅的主色底。
  progressSurface: '#e9f1ff',
  progressText: componentColors.colorPrimary,
  warningBorder: componentSurfaces.colorWarningBorder,
  // 逐包查看中选中字段对应的字节。
  markSurface: '#ffd666',
  // 通信内容中规则命中的部分，配白字。
  hitSurface: '#d92d30',
  teal: '#0b9e8a',
  violet: '#7c5cdb',
  chartOrange: '#e8710a',
  chartNeutral: '#8491a7',
  chartGrid: '#e9eef6',
  screenWorkspace: '#0a1326',
  screenPanel: '#101d36',
  screenMetric: '#13233f',
  screenLine: '#22365a',
  screenText: '#eaf2ff',
  screenMuted: '#a6bad9',
  screenNumber: '#7fd3ff',
  screenLink: '#6db8ff',
  screenBlue: '#5aa9ff',
  screenTeal: '#3fd6ae',
  screenAmber: '#ffc55c',
  screenDanger: '#ff8d98',
  screenChartBlue: '#3f8cf0',
  screenChartTeal: '#1fae8c',
  screenChartViolet: '#9a7cf0',
  screenChartAmber: '#cf842a',
  syntaxVariable: '#7434bb',
  syntaxOption: '#8a4700',
  syntaxNumber: '#b42340',
  syntaxKeyword: componentColors.colorPrimaryTextActive,
  syntaxString: '#087a43',
} as const;

export const chartPalette = [palette.primary, palette.teal, palette.violet, palette.chartOrange, palette.chartNeutral];
export const screenChartColorKeys = [
  'screenChartBlue',
  'screenChartTeal',
  'screenChartViolet',
  'screenChartAmber',
] as const;
export const screenChartPalette = screenChartColorKeys.map(key => palette[key]);

// 根级变量同样覆盖挂载到 body 的弹窗与通知，避免浮层脱离配色体系。
export function applyPalette() {
  for (const [key, value] of Object.entries(palette)) {
    document.documentElement.style.setProperty(
      '--' + key.replace(/[A-Z]/g, letter => '-' + letter.toLowerCase()),
      value,
    );
  }
}

// 组件取值遵循项目固定的 Ant Design Vue 4.2.6 Token 接口。
export const appTheme = {
  algorithm: theme.defaultAlgorithm,
  token: {
    ...componentSeeds,
    ...componentSurfaces,
    // 库默认链接跟随信息色；记录入口与链接按钮统一使用主色。
    colorLink: palette.link,
    colorLinkHover: palette.primaryHover,
    colorLinkActive: palette.primaryActive,
    colorText: palette.text,
    colorTextSecondary: palette.muted,
    colorTextDescription: palette.muted,
    // 关闭状态的开关底色与输入框图标取自这两项，库默认的浅灰难以辨认。
    colorTextTertiary: palette.muted,
    colorTextQuaternary: palette.textPlaceholder,
    colorTextPlaceholder: palette.textPlaceholder,
    colorTextDisabled: palette.textDisabled,
    colorBorder: palette.controlBorder,
    colorBorderSecondary: palette.line,
    colorBgContainer: palette.surface,
    colorBgLayout: palette.workspace,
    colorBgContainerDisabled: palette.controlDisabled,
    colorFillAlter: palette.tableHeader,
    colorTextHeading: palette.text,
    borderRadius: 6,
    borderRadiusLG: 8,
    borderRadiusXS: 4,
    fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif',
    fontSize: 14,
    controlHeight: 32,
  },
  components: {
    Menu: {
      colorItemText: palette.recordText,
      colorItemTextHover: palette.link,
      colorItemTextSelected: palette.link,
      colorItemBgHover: palette.rowHover,
      colorItemBgSelected: palette.navSelected,
      colorItemBgActive: palette.tabSelected,
      colorSubItemBg: palette.surface,
    },
    Table: { colorFillAlter: palette.tableHeader, colorTextHeading: palette.fieldLabel },
    Form: { marginLG: 16, paddingXS: 6 },
    Modal: { borderRadiusLG: 12 },
  },
} satisfies ThemeConfig;
