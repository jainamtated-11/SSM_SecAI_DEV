const API_URL = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000/api';

class ApiClient {
  private token: string | null = null;

  setToken(token: string) {
    this.token = token;
    if (typeof window !== 'undefined') localStorage.setItem('secai_token', token);
  }

  getToken(): string | null {
    if (this.token) return this.token;
    if (typeof window !== 'undefined') return localStorage.getItem('secai_token');
    return null;
  }

  clearToken() {
    this.token = null;
    if (typeof window !== 'undefined') localStorage.removeItem('secai_token');
  }

  async fetch(path: string, options: RequestInit = {}) {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      ...(options.headers as Record<string, string>),
    };
    const token = this.getToken();
    if (token) headers['Authorization'] = `Bearer ${token}`;

    const res = await fetch(`${API_URL}${path}`, { ...options, headers });

    if (res.status === 401) {
      this.clearToken();
      if (typeof window !== 'undefined') window.location.href = '/login';
      throw new Error('Unauthorized');
    }

    if (!res.ok) {
      const text = await res.text();
      throw new Error(text);
    }

    return res.json();
  }

  async login(username: string, password: string) {
    const formData = new URLSearchParams();
    formData.append('username', username);
    formData.append('password', password);

    const token = this.getToken();
    const headers: Record<string, string> = {
      'Content-Type': 'application/x-www-form-urlencoded',
    };
    if (token) headers['Authorization'] = `Bearer ${token}`;

    const res = await fetch(`${API_URL}/auth/login`, {
      method: 'POST',
      headers,
      body: formData.toString(),
    });

    if (!res.ok) {
      const text = await res.text();
      throw new Error(text);
    }

    return res.json();
  }

  getDashboard() {
    return this.fetch('/dashboard');
  }

  getFrameworks() {
    return this.fetch('/frameworks');
  }

  getFramework(id: number) {
    return this.fetch(`/frameworks/${id}`);
  }

  getCompliance(params?: string) {
    return this.fetch(`/compliance${params ? '?' + params : ''}`);
  }

  createCompliance(data: { control_id: number; status: string; evidence_type: string; notes: string }) {
    return this.fetch('/compliance', { method: 'POST', body: JSON.stringify(data) });
  }

  updateCompliance(id: number, data: { status?: string; notes?: string; evidence_type?: string }) {
    return this.fetch(`/compliance/${id}`, { method: 'PUT', body: JSON.stringify(data) });
  }

  getAlerts(params?: string) {
    return this.fetch(`/alerts${params ? '?' + params : ''}`);
  }

  getAlertStats() {
    return this.fetch('/alerts/stats');
  }

  getAuditLog(params?: string) {
    return this.fetch(`/audit-log${params ? '?' + params : ''}`);
  }

  triggerSync() {
    return this.fetch('/sync/trigger', { method: 'POST' });
  }

  getSyncStatus() {
    return this.fetch('/sync/status');
  }
}

export const api = new ApiClient();
