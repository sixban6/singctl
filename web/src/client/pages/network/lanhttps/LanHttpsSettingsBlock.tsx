import React, { useEffect, useState } from 'react';
import { Globe, KeyRound, Settings2 } from 'lucide-react';
import {
  Badge,
  CollapsibleBox,
  FIELD_CLS,
  FormField,
  OptionCardGrid,
  SaveFooterBar,
  ToggleRow,
} from '../../../../ui';
import { CloudflareZonePicker } from './CloudflareZonePicker';
import { maskRouteHost } from './lanHttpsHelpers';

export interface LanHttpsSettingsBlockProps {
  enabled: boolean;
  certMode: 'local_ca' | 'acme_cf';
  savedCertMode: 'local_ca' | 'acme_cf';
  listenPort: string;
  domain: string;
  savedDomain: string;
  cfDnsKey: string;
  clearCfKey: boolean;
  hasCfDnsKey: boolean;
  autoHomeDomain: boolean;
  hasChanges: boolean;
  saving: boolean;
  disabled: boolean;
  privacyMask: boolean;
  onCertModeChange: (next: 'local_ca' | 'acme_cf') => void;
  onListenPortChange: (next: string) => void;
  onDomainChange: (next: string) => void;
  onCfDnsKeyChange: (next: string) => void;
  onClearCfKeyChange: (next: boolean) => void;
  onAutoHomeDomainChange: (next: boolean) => void;
  onReset: () => void;
  onSave: () => void;
}

export const LanHttpsSettingsBlock: React.FC<LanHttpsSettingsBlockProps> = ({
  enabled,
  certMode,
  savedCertMode,
  listenPort,
  domain,
  savedDomain,
  cfDnsKey,
  clearCfKey,
  hasCfDnsKey,
  autoHomeDomain,
  hasChanges,
  saving,
  disabled,
  privacyMask,
  onCertModeChange,
  onListenPortChange,
  onDomainChange,
  onCfDnsKeyChange,
  onClearCfKeyChange,
  onAutoHomeDomainChange,
  onReset,
  onSave,
}) => {
  const [open, setOpen] = useState<boolean>(() => !enabled);

  useEffect(() => {
    if (!enabled || hasChanges) setOpen(true);
  }, [enabled, hasChanges]);

  const summaryText =
    savedCertMode === 'acme_cf'
      ? `Cloudflare 真证书${savedDomain ? ` · *.${maskRouteHost(savedDomain, privacyMask)}` : ''} · :${listenPort || '443'}`
      : `内置 Root CA (.home) · :${listenPort || '443'}`;

  return (
    <CollapsibleBox
      open={open}
      onToggle={() => setOpen((v) => !v)}
      title={
        <span className="inline-flex items-center gap-1.5">
          <Settings2 className="w-3.5 h-3.5 text-sky-400" />
          <span>证书模式与参数设置</span>
        </span>
      }
      badge={
        <div className="flex items-center gap-1.5">
          <Badge tone="neutral">{summaryText}</Badge>
          {hasChanges && <Badge tone="warn">有未保存更改</Badge>}
        </div>
      }
    >
      <div className="space-y-4 pt-1">
        <OptionCardGrid<'acme_cf' | 'local_ca'>
          cols={2}
          selectedKey={certMode}
          savedKey={savedCertMode}
          disabled={disabled}
          onSelect={onCertModeChange}
          options={[
            {
              key: 'acme_cf',
              title: 'Cloudflare DNS-01 通配符真证书',
              tag: '推荐 · 免装 CA',
              icon: <Globe className="w-4 h-4 text-sky-400" />,
              desc: '全家手机、电脑免装 CA 直接绿锁（Let’s Encrypt 真证书），自动生成 singctl / luci / adguard 子域名，仅绑私网监听。',
              footer: '支持 *.lan.example.com · 60 天自动续签',
            },
            {
              key: 'local_ca',
              title: '内置私有 Root CA（.home 免域名）',
              tag: '零公网域名',
              icon: <KeyRound className="w-4 h-4 text-emerald-400" />,
              desc: '无需域名或 Cloudflare，自动签发 365 天私网证书覆盖 .home 与路由内网 IP，搭配 Apple 描述文件一键信任。',
              footer: 'ECDSA P-256 · TLS 1.3 · 开箱即用',
            },
          ]}
        />

        {certMode === 'acme_cf' && (
          <CloudflareZonePicker
            domain={domain}
            listenPort={Number.parseInt(listenPort, 10) || 443}
            cfDnsKey={cfDnsKey}
            clearCfKey={clearCfKey}
            hasCfDnsKey={hasCfDnsKey}
            disabled={disabled}
            privacyMask={privacyMask}
            onDomainChange={onDomainChange}
            onCfDnsKeyChange={onCfDnsKeyChange}
            onClearCfKeyChange={onClearCfKeyChange}
          />
        )}

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-start">
          <FormField label="私网监听端口" hint="默认 443，不可与 WebUI 端口冲突">
            <input
              type="number"
              min={1}
              max={65535}
              value={listenPort}
              disabled={disabled}
              onChange={(e) => onListenPortChange(e.target.value)}
              className={`${FIELD_CLS} font-mono`}
            />
          </FormField>
          <div className="sm:col-span-2 pt-0 sm:pt-5">
            <ToggleRow
              icon={<Globe className="w-4 h-4 text-sky-400" />}
              title="自动整合 .home 设备与内置路由面板"
              description="自动为 singctl / luci / router / adguard 及本地域名设备生成 HTTPS 反代入口"
              checked={autoHomeDomain}
              disabled={disabled}
              onChange={onAutoHomeDomainChange}
            />
          </div>
        </div>

        <SaveFooterBar
          statusNode={
            enabled
              ? '保存后热重载 TLS 1.3 反代路由、证书 SAN 并自动同步本地 DNS'
              : '保存配置并立即启用纯内网 HTTPS 反向代理'
          }
          hasChanges={hasChanges || !enabled}
          saving={saving}
          disabled={disabled}
          saveLabel={enabled ? '保存并应用 HTTPS' : '保存并启用 HTTPS'}
          onReset={onReset}
          onSave={onSave}
        />
      </div>
    </CollapsibleBox>
  );
};
