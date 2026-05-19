'use client';

import './globals.css';
import { usePathname, useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';
import Sidebar from '@/components/Sidebar';

export default function RootLayout({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const isLoginPage = pathname === '/login';
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [checking, setChecking] = useState(true);

  useEffect(() => {
    const token = localStorage.getItem('secai_token');
    setIsAuthenticated(!!token);
    setChecking(false);

    if (!token && pathname !== '/login') {
      router.push('/login');
    }
  }, [pathname, router]);

  if (checking) {
    return (
      <html lang="en">
        <head>
          <title>SecAi - Compliance Dashboard</title>
        </head>
        <body className="bg-[#0A0A0A]">
          <div className="min-h-screen flex items-center justify-center">
            <div className="w-8 h-8 border-2 border-blue-500 border-t-transparent rounded-full animate-spin" />
          </div>
        </body>
      </html>
    );
  }

  if (isLoginPage || !isAuthenticated) {
    return (
      <html lang="en">
        <head>
          <title>SecAi - Sign In</title>
        </head>
        <body className="bg-[#0A0A0A]">{children}</body>
      </html>
    );
  }

  return (
    <html lang="en">
      <head>
        <title>SecAi - Compliance Dashboard</title>
      </head>
      <body className="bg-[#0A0A0A]">
        <Sidebar />
        <main className="lg:ml-64 min-h-screen p-6 pt-16 lg:pt-6">
          {children}
        </main>
      </body>
    </html>
  );
}
