import type { ReactNode } from "react";
import { AuthProvider } from "@/app/context/AuthContext";

export default function AuthLayout({
  children,
}: Readonly<{
  children: ReactNode;
}>) {
  return <AuthProvider>{children}</AuthProvider>;
}
