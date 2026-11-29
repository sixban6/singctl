import { redactInlineSensitive } from '../../../../lib/privacyMask';
import { VlanOverview, VlanPortMode, VlanPresetTemplate, VlanSaveSegmentRequest, VlanSegment } from '../../../types';

export interface SegmentTheme { border: string; hoverBorder: string; bg: string; text: string; dot: string; bar: string; pillBg: string; }
const mkTheme = (c: string): SegmentTheme => ({
  border: `border-${c}-500/35`, hoverBorder: `hover:border-${c}-500/55`, bg: `bg-${c}-500/10`,
  text: `text-${c}-300`, dot: `bg-${c}-400`, bar: `bg-${c}-500`, pillBg: `bg-${c}-500/15 border-${c}-500/35 text-${c}-300`,
});
const THEMES: Record<string, SegmentTheme> = {
  lan: mkTheme('emerald'), wifi: mkTheme('sky'), iot: mkTheme('amber'), guest: mkTheme('violet'), wired: mkTheme('cyan'),
};

export function getSegmentTheme(segId?: string, preset?: string): SegmentTheme {
  if (segId === 'lan') return THEMES.lan;
  return (preset && THEMES[preset]) || (segId && THEMES[segId]) || THEMES.wired;
}
export const formatSpeedMbps = (s: number): string =>
  s >= 10000 ? `${(s / 1000).toFixed(0)}G` : s >= 2500 ? '2.5G' : s >= 1000 ? '1G' : s > 0 ? `${s}M` : '';

export function buildDraftFromPreset(p: VlanPresetTemplate): VlanSaveSegmentRequest {
  const w = p.defaultWireless, pol = p.defaultPolicy;
  return {
    id: p.suggestedId, displayName: p.recommendedName, preset: p.id, vlanId: p.suggestedVlanId, ipAddr: p.suggestedIpAddr,
    netmask: '255.255.255.0', dhcpStart: 100, dhcpLimit: 150, leaseTime: p.id === 'guest' ? '2h' : '12h', dhcpDns: [],
    ipv6Mode: p.defaultIpv6Mode || 'off', proxyMode: p.defaultProxyMode || 'direct', ports: {},
    wireless: { enabled: Boolean(w?.enabled), radio: w?.radio || '', band: w?.band || '', ssid: w?.ssid || '', password: '', passwordConfigured: false, encryption: w?.encryption || 'psk2', isolate: Boolean(w?.isolate) },
    policy: { allowWan: pol?.allowWan ?? true, blockRouterMgmt: pol?.blockRouterMgmt ?? true, blockUpstreamLan: pol?.blockUpstreamLan ?? true, allowFromMainLan: pol?.allowFromMainLan ?? true, allowForwardTo: [...(pol?.allowForwardTo ?? [])], trustedSourceIps: [...(pol?.trustedSourceIps ?? [])], allowMdns: pol?.allowMdns ?? false },
    ttlSec: 180,
  };
}

export function buildDraftFromSegment(seg: VlanSegment, overview: VlanOverview): VlanSaveSegmentRequest {
  const ports: Record<string, VlanPortMode> = {};
  for (const [k, v] of Object.entries(seg.ports ?? {})) if (v === 'access' || v === 'trunk') ports[k] = v;
  const defaultRadio = (overview.radios ?? [])[0]?.name || '';
  return {
    id: seg.id, displayName: seg.displayName || seg.id, preset: seg.preset || 'wifi',
    vlanId: seg.vlanId > 0 ? seg.vlanId : 10, ipAddr: seg.ipAddr, netmask: seg.netmask || '255.255.255.0',
    dhcpStart: seg.dhcpStart || 100, dhcpLimit: seg.dhcpLimit || 150, leaseTime: seg.leaseTime || '12h',
    dhcpDns: [...(seg.dhcpDns ?? [])], ipv6Mode: seg.ipv6Mode || 'off', proxyMode: seg.proxyMode || 'follow', ports,
    wireless: seg.wireless
      ? { enabled: seg.wireless.enabled, section: seg.wireless.section, radio: seg.wireless.radio || defaultRadio, band: seg.wireless.band, ssid: seg.wireless.ssid || '', password: '', passwordConfigured: Boolean(seg.wireless.passwordConfigured), encryption: seg.wireless.encryption || 'psk2', isolate: Boolean(seg.wireless.isolate) }
      : { enabled: false, radio: defaultRadio, ssid: '', password: '', passwordConfigured: false, encryption: 'psk2', isolate: seg.preset === 'iot' || seg.preset === 'guest' },
    policy: { allowWan: seg.policy?.allowWan ?? true, blockRouterMgmt: seg.policy?.blockRouterMgmt ?? false, blockUpstreamLan: seg.policy?.blockUpstreamLan ?? false, allowFromMainLan: seg.policy?.allowFromMainLan ?? false, allowForwardTo: [...(seg.policy?.allowForwardTo ?? [])], trustedSourceIps: [...(seg.policy?.trustedSourceIps ?? [])], allowMdns: seg.policy?.allowMdns ?? false },
    ttlSec: 180,
  };
}

export const parseDnsInput = (raw: string): string[] => raw.split(/[\s,，;]+/).map((s) => s.trim()).filter(Boolean);
export const maskVlanText = (text: string, privacyMask: boolean): string => (!privacyMask || !text ? text : redactInlineSensitive(text, true));
export const isPrivateIPv4 = (ip?: string): boolean => Boolean(ip && (ip.startsWith('10.') || ip.startsWith('192.168.') || /^172\.(1[6-9]|2\d|3[0-1])\./.test(ip)));

const WIFI_UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ', WIFI_LOWER = 'abcdefghijkmnopqrstuvwxyz', WIFI_DIGIT = '23456789', WIFI_ALL = WIFI_UPPER + WIFI_LOWER + WIFI_DIGIT;
function unbiasedRandomIndex(max: number): number {
  const c = typeof window !== 'undefined' ? window.crypto : undefined;
  if (!c?.getRandomValues) return Math.floor(Math.random() * max);
  const limit = Math.floor(256 / max) * max, buf = new Uint8Array(1);
  for (;;) { c.getRandomValues(buf); if (buf[0] < limit) return buf[0] % max; }
}
export function generateReadableWifiPassword(): string {
  const chars = [WIFI_UPPER[unbiasedRandomIndex(WIFI_UPPER.length)], WIFI_LOWER[unbiasedRandomIndex(WIFI_LOWER.length)], WIFI_DIGIT[unbiasedRandomIndex(WIFI_DIGIT.length)]];
  while (chars.length < 12) chars.push(WIFI_ALL[unbiasedRandomIndex(WIFI_ALL.length)]);
  for (let i = chars.length - 1; i > 0; i--) { const j = unbiasedRandomIndex(i + 1); [chars[i], chars[j]] = [chars[j], chars[i]]; }
  return `${chars.slice(0, 4).join('')}-${chars.slice(4, 8).join('')}-${chars.slice(8, 12).join('')}`;
}
