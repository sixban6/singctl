import React, { useMemo, useState } from 'react';
import { Check, Globe, Search, Sparkles } from 'lucide-react';
import { Badge, Button, FIELD_CLS, FormField, InfoBanner, ToggleRow, useToast } from '../../../../ui';
import { clientApi } from '../../../api';
import { ClientLANHTTPSCFZone } from '../../../types';
import { buildMaskedHttpsLabel, maskRouteHost } from './lanHttpsHelpers';

const PREFIX_OPTIONS = [
  { value: 'home', label: 'home' },
  { value: 'lan', label: 'lan' },
  { value: 'int', label: 'int' },
  { value: '', label: '主域名（最短）' },
] as const;
type SubdomainPrefix = (typeof PREFIX_OPTIONS)[number]['value'];

const NON_EMPTY_PREFIXES = ['home', 'lan', 'int'] as const;
const PREVIEW_SUBHOSTS = ['singctl', 'luci', 'router', 'adguard'] as const;

function buildZoneDomain(zoneName: string, pfx: SubdomainPrefix): string {
  const cleanZone = zoneName.trim().toLowerCase().replace(/\.$/, '');
  if (!cleanZone) return '';
  return pfx ? `${pfx}.${cleanZone}` : cleanZone;
}

export interface CloudflareZonePickerProps {
  domain: string;
  listenPort: number;
  cfDnsKey: string;
  clearCfKey: boolean;
  hasCfDnsKey: boolean;
  disabled: boolean;
  privacyMask: boolean;
  onDomainChange: (next: string) => void;
  onCfDnsKeyChange: (next: string) => void;
  onClearCfKeyChange: (next: boolean) => void;
}

export const CloudflareZonePicker: React.FC<CloudflareZonePickerProps> = ({
  domain,
  listenPort,
  cfDnsKey,
  clearCfKey,
  hasCfDnsKey,
  disabled,
  privacyMask,
  onDomainChange,
  onCfDnsKeyChange,
  onClearCfKeyChange,
}) => {
  const { success, toast } = useToast();
  const [prefix, setPrefix] = useState<SubdomainPrefix>('home');
  const [probing, setProbing] = useState(false);
  const [zones, setZones] = useState<ClientLANHTTPSCFZone[]>([]);
  const [probeError, setProbeError] = useState<string | null>(null);
  const [selectedZoneName, setSelectedZoneName] = useState<string>('');

  const canProbe = Boolean(cfDnsKey.trim() || (hasCfDnsKey && !clearCfKey));
  const cleanDomain = domain.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');

  const applyZoneWithPrefix = (zoneName: string, pfx: SubdomainPrefix) => {
    const cleanZone = zoneName.trim().toLowerCase().replace(/\.$/, '');
    if (!cleanZone) return;
    setSelectedZoneName(cleanZone);
    onDomainChange(buildZoneDomain(cleanZone, pfx));
  };

  const handlePrefixChange = (nextPrefix: SubdomainPrefix) => {
    setPrefix(nextPrefix);
    const matchedZone =
      selectedZoneName ||
      zones.find((z) => {
        const zn = z.name.toLowerCase();
        return cleanDomain === zn || cleanDomain.endsWith(`.${zn}`);
      })?.name;
    if (matchedZone) {
      applyZoneWithPrefix(matchedZone, nextPrefix);
      return;
    }
    const existingPrefix = NON_EMPTY_PREFIXES.find((p) => cleanDomain.startsWith(`${p}.`));
    if (existingPrefix && cleanDomain.split('.').length >= 3) {
      const base = cleanDomain.slice(existingPrefix.length + 1);
      onDomainChange(buildZoneDomain(base, nextPrefix));
      return;
    }
    if (nextPrefix && cleanDomain && cleanDomain.includes('.') && !cleanDomain.startsWith(`${nextPrefix}.`)) {
      onDomainChange(buildZoneDomain(cleanDomain, nextPrefix));
    }
  };

  const handleProbeZones = async () => {
    if (!canProbe || probing || disabled) return;
    setProbing(true);
    setProbeError(null);
    try {
      const useApex = prefix === '';
      const res = await clientApi.probeLANHTTPSCFZones(cfDnsKey.trim() || undefined, prefix, useApex);
      const list = Array.isArray(res?.zones) ? res.zones : [];
      setZones(list);
      if (list.length === 0) {
        setProbeError('该 Token 下未发现处于 active 状态的 Cloudflare 域名；你仍可在下方手动填写内网域名。');
        return;
      }
      if (list.length === 1) {
        const only = list[0];
        const generated = useApex
          ? only.name.toLowerCase()
          : only.suggestedSubdomain || buildZoneDomain(only.name, prefix);
        setSelectedZoneName(only.name.toLowerCase());
        onDomainChange(generated);
        success(`已探测到 ${maskRouteHost(only.name, privacyMask)}，并生成 ${maskRouteHost(generated, privacyMask)}`);
        return;
      }
      toast(`已探测到 ${list.length} 个可用域名，点击下方域名即可一键生成内网域名`, 'info');
    } catch (err: unknown) {
      const raw = err instanceof Error ? err.message : '探测 Cloudflare 域名失败';
      const isAuthErr = /\b(401|403)\b|unauthorized|forbidden|permission|auth|认证|权限/i.test(raw);
      setProbeError(
        isAuthErr
          ? `${raw}。请确认 API Token 同时具备 Zone:Zone:Read 与 Zone:DNS:Edit 权限；也可直接在下方手动填写内网域名。`
          : `${raw}。请检查 Token 是否具备 Zone:Zone:Read 与 Zone:DNS:Edit 权限，或直接在下方手动填写内网域名。`,
      );
    } finally {
      setProbing(false);
    }
  };

  const previewUrls = useMemo(() => {
    if (!cleanDomain || !cleanDomain.includes('.')) return [];
    return PREVIEW_SUBHOSTS.map((sub) => buildMaskedHttpsLabel(`${sub}.${cleanDomain}`, listenPort, privacyMask));
  }, [cleanDomain, listenPort, privacyMask]);

  return (
    <div className="space-y-3 rounded-xl border border-sky-500/20 bg-sky-500/[0.04] p-3.5">
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-start">
        <FormField
          label={
            <div className="flex items-center justify-between gap-2">
              <span>Cloudflare DNS API Token</span>
              {hasCfDnsKey && !clearCfKey && <Badge tone="ok">已保存</Badge>}
            </div>
          }
          hint={
            hasCfDnsKey && !clearCfKey
              ? '留空将沿用已存 Token；支持直接点击右侧自动探测域名'
              : '建议授予 Zone:Zone:Read（探测域名）+ Zone:DNS:Edit（签发证书）权限'
          }
        >
          <div className="flex items-center gap-2">
            <input
              type="password"
              value={cfDnsKey}
              disabled={disabled || clearCfKey || probing}
              onChange={(e) => {
                onCfDnsKeyChange(e.target.value);
                if (probeError) setProbeError(null);
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && canProbe && !probing && !disabled) {
                  e.preventDefault();
                  void handleProbeZones();
                }
              }}
              placeholder={hasCfDnsKey ? '•••••• (留空保持不变)' : '填写 Cloudflare API Token'}
              className={`${FIELD_CLS} flex-1 min-w-0`}
            />
            <Button
              type="button"
              size="sm"
              variant={cleanDomain ? 'secondary' : 'primary'}
              loading={probing}
              disabled={disabled || !canProbe}
              icon={<Search className="w-3.5 h-3.5" />}
              title={canProbe ? '用当前或已保存的 Token 自动探测账号下的域名' : '请先输入 Cloudflare API Token'}
              onClick={() => void handleProbeZones()}
              className="shrink-0"
            >
              自动探测域名
            </Button>
          </div>
        </FormField>

        <FormField
          label={
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <span>内网基础域名</span>
              <div className="inline-flex items-center gap-1 flex-wrap" role="group" aria-label="快捷子域前缀">
                <span className="text-[10px] text-slate-400">前缀:</span>
                {PREFIX_OPTIONS.map((opt) => {
                  const active = prefix === opt.value;
                  return (
                    <button
                      key={opt.value || 'apex'}
                      type="button"
                      disabled={disabled || probing}
                      onClick={() => handlePrefixChange(opt.value)}
                      className={`px-1.5 py-0.5 rounded text-[10px] border transition-colors cursor-pointer disabled:opacity-50 ${
                        opt.value ? 'font-mono' : ''
                      } ${
                        active
                          ? 'bg-sky-500/20 text-sky-300 border-sky-400/45 font-semibold'
                          : 'bg-slate-900/70 text-slate-400 border-slate-700/70 hover:text-slate-200 hover:border-slate-600'
                      }`}
                    >
                      {opt.label}
                    </button>
                  );
                })}
              </div>
            </div>
          }
          required
          hint="自动申请 domain + *.domain 通配符真证书并同步本地 DNS"
        >
          <input
            type={privacyMask ? 'password' : 'text'}
            value={domain}
            disabled={disabled}
            onChange={(e) => onDomainChange(e.target.value)}
            placeholder={prefix ? `${prefix}.example.com` : 'example.com'}
            className={`${FIELD_CLS} font-mono`}
          />
        </FormField>
      </div>

      {probeError && (
        <InfoBanner tone="warn" title="自动探测未返回可用域名">
          {probeError}
        </InfoBanner>
      )}

      {zones.length > 1 && (
        <div className="space-y-1.5">
          <div className="text-[11px] text-sky-300 flex items-center gap-1.5">
            <Sparkles className="w-3.5 h-3.5 shrink-0" />
            <span>
              检测到 {zones.length} 个 Cloudflare 域名，点选一键生成{' '}
              {prefix ? <code className="font-mono">{prefix}.&lt;域名&gt;</code> : <strong>主域名（最短 2 级）</strong>}：
            </span>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {zones.map((z) => {
              const target = buildZoneDomain(z.name, prefix);
              const active = cleanDomain === target || selectedZoneName === z.name.toLowerCase();
              return (
                <button
                  key={z.id || z.name}
                  type="button"
                  disabled={disabled}
                  onClick={() => {
                    applyZoneWithPrefix(z.name, prefix);
                    success(`已生成内网基础域名 ${maskRouteHost(target, privacyMask)}`);
                  }}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-mono border transition-all cursor-pointer disabled:opacity-50 ${
                    active
                      ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40 font-semibold'
                      : 'bg-slate-950/70 text-slate-200 border-slate-700/80 hover:border-sky-400/50 hover:text-sky-300'
                  }`}
                >
                  {active ? <Check className="w-3 h-3 text-emerald-400" /> : <Globe className="w-3 h-3 text-sky-400" />}
                  <span>{maskRouteHost(target, privacyMask)}</span>
                </button>
              );
            })}
          </div>
        </div>
      )}

      {previewUrls.length > 0 && (
        <div className="rounded-lg border border-emerald-500/20 bg-emerald-500/[0.06] px-3 py-2 text-[11px] space-y-1">
          <div className="text-emerald-300 font-medium flex items-center gap-1.5">
            <Sparkles className="w-3 h-3 shrink-0" />
            <span>启用后将自动生成并同步以下免装 CA 绿锁入口：</span>
          </div>
          <div className="flex flex-wrap gap-1.5 font-mono text-emerald-200/90">
            {previewUrls.map((u) => (
              <span key={u} className="px-2 py-0.5 rounded bg-slate-950/70 border border-emerald-500/20">
                {u}
              </span>
            ))}
          </div>
        </div>
      )}

      {hasCfDnsKey && (
        <ToggleRow
          title="清空已保存的 Cloudflare DNS Token"
          checked={clearCfKey}
          disabled={disabled}
          onChange={(next) => {
            onClearCfKeyChange(next);
            if (next) setProbeError(null);
          }}
        />
      )}
    </div>
  );
};
