// Thin wrapper around fetch() for the gateway's REST API.
export type Priority = 'critical' | 'high' | 'medium' | 'low';
export type Status = 'open' | 'in_progress' | 'fixed' | 'accepted';
export type AssetType = 'server' | 'workstation' | 'network' | 'medical' | 'other';

export interface Me { id: number; email: string; role: string; org_id: number; organization: string }
export interface Asset {
  id: number; hostname: string; type: AssetType; criticality: number; location: string;
  software_count?: number; open_findings?: number; max_risk?: number | null;
}
export interface Software { id: number; asset_id: number; vendor: string; product: string; version: string; open_findings?: number }
export interface Finding {
  id: number; cve_id: string; cvss_score: number | null; in_kev: boolean; kev_due: string | null; summary: string;
  risk_score: number; priority: Priority; status: Status; first_seen: string; fixed_at: string | null;
  software_id: number; vendor: string; product: string; version: string;
  asset_id: number; hostname: string; criticality: number;
}
export interface Dashboard {
  critical_open: number; kev_open: number; open_total: number; mean_days_to_fix: number | null;
  assets: number; software: number; by_priority: Record<Priority, number>; top_findings: Finding[];
}
export interface Cve {
  cve_id: string; description: string; cvss_score: number | null; cvss_version: string | null; severity: string | null;
  published: string | null; in_kev: boolean; kev_date_added: string | null; kev_due: string | null; references: string[];
  affected: { vendor: string; product: string; version_exact: string | null; start_incl: string | null;
    start_excl: string | null; end_incl: string | null; end_excl: string | null }[];
}
export interface ProductSuggestion { vendor: string; product: string; example: string; versions: number }
export interface RefreshResult { matched: number; pending: { vendor: string; product: string; error?: string | null }[] }

const TOKEN_KEY = 'vulnradar_token';

export const auth = {
  get token(): string | null { return localStorage.getItem(TOKEN_KEY); },
  set(token: string): void { localStorage.setItem(TOKEN_KEY, token); },
  clear(): void { localStorage.removeItem(TOKEN_KEY); },
};

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

async function request<T>(method: string, path: string, body?: unknown, form = false): Promise<T> {
  const headers: Record<string, string> = {};
  if (auth.token) headers.authorization = `Bearer ${auth.token}`;
  let payload: BodyInit | undefined;
  if (body !== undefined) {
    if (form) {
      payload = new URLSearchParams(body as Record<string, string>);
    } else {
      headers['content-type'] = 'application/json';
      payload = JSON.stringify(body);
    }
  }
  const res = await fetch(`/api${path}`, { method, headers, body: payload });
  if (res.status === 401 && auth.token && !path.startsWith('/auth/')) {
    auth.clear();
    location.hash = '#/login';
  }
  if (res.status === 204) return undefined as T;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(res.status, data.detail ?? `Request failed (${res.status})`);
  return data as T;
}

export const api = {
  register: (organization: string, email: string, password: string) =>
    request<{ access_token: string }>('POST', '/auth/register', { organization, email, password }),
  login: (username: string, password: string) =>
    request<{ access_token: string }>('POST', '/auth/token', { grant_type: 'password', username, password }, true),
  me: () => request<Me>('GET', '/me'),
  dashboard: () => request<Dashboard>('GET', '/dashboard'),
  assets: () => request<Asset[]>('GET', '/assets'),
  asset: (id: number) => request<Asset & { software: Software[] }>('GET', `/assets/${id}`),
  createAsset: (a: Partial<Asset>) => request<Asset>('POST', '/assets', a),
  updateAsset: (id: number, a: Partial<Asset>) => request<Asset>('PUT', `/assets/${id}`, a),
  deleteAsset: (id: number) => request<void>('DELETE', `/assets/${id}`),
  addSoftware: (assetId: number, s: { vendor: string; product: string; version: string }) =>
    request<Software>('POST', `/assets/${assetId}/software`, s),
  updateSoftware: (id: number, version: string) => request<Software>('PUT', `/software/${id}`, { version }),
  deleteSoftware: (id: number) => request<void>('DELETE', `/software/${id}`),
  findings: (q: Record<string, string | number | undefined> = {}) => {
    const qs = new URLSearchParams(Object.entries(q).filter(([, v]) => v !== undefined && v !== '') as [string, string][]);
    return request<Finding[]>('GET', `/findings${qs.size ? `?${qs}` : ''}`);
  },
  setStatus: (id: number, status: Status) => request<{ id: number; status: Status }>('PATCH', `/findings/${id}`, { status }),
  refresh: () => request<RefreshResult>('POST', '/findings/refresh'),
  cve: (id: string) => request<Cve>('GET', `/cves/${encodeURIComponent(id)}`),
  suggest: (q: string) => request<ProductSuggestion[]>('GET', `/products/suggest?q=${encodeURIComponent(q)}`),
};
