import { BadgeTone } from '../../../../ui';
import { redactInlineSensitive } from '../../../../lib/privacyMask';

const LOCAL_SUFFIXES = ['.home', '.home.arpa', '.lan'];
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

export function isLocalSuffixHost(host: string): boolean {
  const lower = host.trim().toLowerCase();
  if (!lower || lower === 'localhost') return true;
  return LOCAL_SUFFIXES.some((s) => lower === s.slice(1) || lower.endsWith(s));
}

export function maskRouteHost(host: string, privacyMask: boolean): string {
  const clean = (host || '').trim();
  if (!clean) return '-';
  if (!privacyMask) return clean;
  if (isLocalSuffixHost(clean)) return clean;
  if (IPV4_RE.test(clean) || clean.includes(':')) return '••••••••';
  const wildcard = clean.startsWith('*.');
  const bare = wildcard ? clean.slice(2) : clean;
  const parts = bare.split('.').filter(Boolean);
  if (parts.length <= 2) return wildcard ? '*.••••••' : '••••••';
  return `${wildcard ? '*.' : ''}${parts[0]}.••••••`;
}

export function maskTargetUrl(target: string, privacyMask: boolean): string {
  const clean = (target || '').trim();
  if (!clean) return '-';
  if (!privacyMask) return clean;
  try {
    const u = new URL(clean);
    const port = u.port ? `:${u.port}` : '';
    const path = u.pathname && u.pathname !== '/' ? u.pathname : '';
    return `${u.protocol}//••••••••${port}${path}`;
  } catch {
    return redactInlineSensitive(clean, true);
  }
}

export function buildHttpsUrl(host: string, listenPort?: number): string {
  const cleanHost = (host || '').trim().replace(/^\*\./, '');
  const formattedHost = cleanHost.includes(':') && !cleanHost.startsWith('[') ? `[${cleanHost}]` : cleanHost;
  const portSuffix = listenPort && listenPort !== 443 ? `:${listenPort}` : '';
  return `https://${formattedHost}${portSuffix}`;
}

export function buildMaskedHttpsLabel(host: string, listenPort: number | undefined, privacyMask: boolean): string {
  const maskedHost = maskRouteHost(host, privacyMask);
  const formattedHost =
    !privacyMask && maskedHost.includes(':') && !maskedHost.startsWith('[') ? `[${maskedHost}]` : maskedHost;
  const portSuffix = listenPort && listenPort !== 443 ? `:${listenPort}` : '';
  return `https://${formattedHost}${portSuffix}`;
}

export function formatDnsEngineLabel(engine?: string): string {
  const key = (engine || '').trim().toLowerCase();
  if (!key) return '';
  if (key === 'adguard' || key === 'adguard_home' || key === 'adguardhome') return 'AdGuard Home';
  if (key === 'smartdns') return 'SmartDNS';
  if (key === 'dnsmasq') return 'dnsmasq';
  return engine || '';
}

export function routeSourceMeta(source?: string): { label: string; tone: BadgeTone } {
  switch ((source || '').toLowerCase()) {
    case 'auto':
      return { label: '内置', tone: 'accent' };
    case 'home_domain':
      return { label: '设备', tone: 'ok' };
    case 'custom':
      return { label: '自定义', tone: 'neutral' };
    default:
      return { label: source || '未知', tone: 'neutral' };
  }
}
