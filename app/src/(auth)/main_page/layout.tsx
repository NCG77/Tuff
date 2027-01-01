import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Operations Console",
};

export default function MainPageLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return children;
}
