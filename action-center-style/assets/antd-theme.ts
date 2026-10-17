import type { ThemeConfig } from "antd";

// Pass to ConfigProvider. Apply references/tokens.md focus styling separately.
// Do not replace screenshot-review quiet actions with primary buttons.
export const actionCenterTheme: ThemeConfig = {
  token: {
    colorPrimary: "#18181b",
    colorText: "#27272a",
    colorTextSecondary: "#71717a",
    colorBorder: "#e4e4e7",
    borderRadius: 16,
    borderRadiusLG: 16,
    borderRadiusSM: 16,
    borderRadiusXS: 16,
    fontSize: 13,
    controlHeight: 34,
    fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif',
  },
  components: {
    Button: { borderRadius: 16, primaryShadow: "0 2px 4px #18181b12" },
    Modal: { borderRadiusLG: 16 },
    Card: { borderRadiusLG: 16 },
    Select: {
      optionSelectedBg: "#eef2ff",
      optionSelectedColor: "#3730a3",
      optionActiveBg: "#fafafa",
    },
    Table: {
      headerBg: "#fafafa",
      headerColor: "#71717a",
      cellPaddingBlock: 14,
      rowSelectedBg: "#eef2ff",
      rowSelectedHoverBg: "#e0e7ff",
      rowHoverBg: "#fafafa",
    },
  },
};
