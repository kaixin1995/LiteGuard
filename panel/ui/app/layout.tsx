import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "LiteGuard 安全面板",
  description: "轻量级多节点主机安全防御与哨兵监控面板。",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="zh-CN" suppressHydrationWarning>
      <body>{children}</body>
    </html>
  );
}
