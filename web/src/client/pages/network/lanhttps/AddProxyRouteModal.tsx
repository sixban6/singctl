import React, { useEffect, useState } from 'react';
import { Globe, Plus, ShieldAlert } from 'lucide-react';
import { ActionModal, Button, FIELD_CLS, FormField, InfoBanner } from '../../../../ui';
import { ClientLANHTTPSRoute } from '../../../types';
import { buildHttpsUrl } from './lanHttpsHelpers';

export const AddProxyRouteModal: React.FC<{
  open: boolean;
  listenPort?: number;
  defaultDomain?: string;
  certMode?: string;
  saving: boolean;
  onClose: () => void;
  onSubmit: (route: ClientLANHTTPSRoute) => Promise<boolean>;
}> = ({ open, listenPort = 443, defaultDomain, certMode, saving, onClose, onSubmit }) => {
  const [host, setHost] = useState('');
  const [target, setTarget] = useState('');
  const [insecureSkipVerify, setInsecureSkipVerify] = useState(false);
  const [err, setErr] = useState('');

  useEffect(() => {
    if (!open) return;
    setHost('');
    setTarget('http://192.168.1.10:8080');
    setInsecureSkipVerify(false);
    setErr('');
  }, [open]);

  const cleanHost = host
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/\.$/, '');
  const cleanTarget = target.trim();
  const placeholderHost =
    certMode === 'acme_cf' && defaultDomain ? `alist.${defaultDomain}` : 'nas.home';

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    if (!cleanHost) {
      setErr('请输入要绑定的访问域名（例如 nas.home 或 alist.lan.example.com）');
      return;
    }
    if (!/^https?:\/\/\S+$/i.test(cleanTarget)) {
      setErr('目标地址必须以 http:// 或 https:// 开头（例如 http://192.168.1.10:5244）');
      return;
    }
    const ok = await onSubmit({
      host: cleanHost,
      target: cleanTarget,
      insecureSkipVerify,
      enabled: true,
    });
    if (ok) onClose();
  };

  return (
    <ActionModal
      open={open}
      onClose={onClose}
      onSubmit={(e) => void handleSubmit(e)}
      icon={<Plus className="w-4 h-4 text-emerald-400" />}
      title="新增自定义 HTTPS 反代"
      subtitle="添加后自动纳入私网 TLS 1.3 反代路由表、证书 SAN 与本地 DNS 重写"
      footer={
        <>
          <Button type="button" size="sm" variant="ghost" disabled={saving} onClick={onClose}>
            取消
          </Button>
          <Button type="submit" size="sm" variant="primary" loading={saving} icon={<Plus className="w-3.5 h-3.5" />}>
            保存并生效
          </Button>
        </>
      }
    >
      <InfoBanner tone="accent" icon={<Globe className="w-4 h-4 text-sky-400" />}>
        <span>访问预览：</span>
        <code className="font-mono text-sky-300 font-semibold">
          {cleanHost ? buildHttpsUrl(cleanHost, listenPort) : buildHttpsUrl(placeholderHost, listenPort)}
        </code>
      </InfoBanner>

      {err && (
        <InfoBanner tone="danger" icon={<ShieldAlert className="w-4 h-4 text-rose-400" />}>
          {err}
        </InfoBanner>
      )}

      <FormField
        label="访问域名 (Host)"
        required
        hint={
          certMode === 'acme_cf' && defaultDomain
            ? `推荐使用 *.${defaultDomain} 下的子域名，直接复用通配符真证书`
            : '支持 .home 本地短域名或自定义内网域名（自动同步本地 DNS）'
        }
      >
        <input
          type="text"
          value={host}
          disabled={saving}
          autoFocus
          onChange={(e) => setHost(e.target.value)}
          placeholder={placeholderHost}
          className={`${FIELD_CLS} font-mono`}
        />
      </FormField>

      <FormField
        label="私网反代目标 (Target URL)"
        required
        hint="受 SSRF 保护，仅允许转发至局域网私网 / 127.0.0.1 / Tailscale 地址"
      >
        <input
          type="text"
          value={target}
          disabled={saving}
          onChange={(e) => setTarget(e.target.value)}
          placeholder="http://192.168.1.10:5244"
          className={`${FIELD_CLS} font-mono`}
        />
      </FormField>

      <label className="flex items-start gap-2.5 p-3 rounded-xl bg-slate-950/60 border border-slate-800/80 cursor-pointer select-none">
        <input
          type="checkbox"
          checked={insecureSkipVerify}
          disabled={saving}
          onChange={(e) => setInsecureSkipVerify(e.target.checked)}
          className="mt-0.5 accent-emerald-500 w-4 h-4"
        />
        <div className="space-y-0.5 text-xs">
          <div className="text-slate-100 font-medium">忽略上游自签 HTTPS 证书校验</div>
          <div className="text-[11px] text-slate-400 leading-relaxed">
            当目标地址是 <code className="font-mono">https://</code> 且使用自签证书（如 ESXi / PVE / NAS）时勾选
          </div>
        </div>
      </label>
    </ActionModal>
  );
};
