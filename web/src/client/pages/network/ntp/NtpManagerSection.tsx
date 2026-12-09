import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity, AlertTriangle, CheckCircle2, Clock, Cpu, Globe, Radio, RefreshCw, RotateCcw, Server, Shield, Sparkles, Zap,
} from 'lucide-react';
import {
  Badge, BadgeTone, Button, CardSkeleton, CollapsibleBox, CopyButton, ErrorRetryBanner, FormField,
  InfoBanner, OptionCardGrid, SaveFooterBar, SectionCard, StatTile, TEXTAREA_CLS, ToggleRow, useToast,
} from '../../../../ui';
import { useAsyncAction, useCachedQuery } from '../../../../hooks';
import { maskFullIP } from '../../../../lib/privacyMask';
import { clientApi } from '../../../api';
import { NTP_STATUS_CACHE_KEY } from '../../../cacheKeys';
import { copyPlainText } from '../../../lib/leakProbes';
import { ClientNTPApplyResponse, ClientNTPClockProbeResult, ClientNTPConfig, ClientNTPSourceInfo, ClientNTPStatusReport } from '../../../types';

const DEFAULT_SERVERS = [
  'ntp.ntsc.ac.cn',
  'ntp.aliyun.com',
  'time1.cloud.tencent.com',
  'ntp.tuna.tsinghua.edu.cn',
  'ntp.tencent.com',
];

const SOURCE_STATE_TONE: Record<string, BadgeTone> = {
  '*': 'ok',
  '+': 'accent',
  '-': 'neutral',
  '~': 'warn',
  'x': 'danger',
  '?': 'danger',
};

const fmtMs = (v?: number, signed = false): string => {
  if (typeof v !== 'number' || Number.isNaN(v)) return '-';
  const abs = Math.abs(v);
  if (abs >= 1000) return `${signed && v > 0 ? '+' : ''}${(v / 1000).toFixed(2)} s`;
  return `${signed && v > 0 ? '+' : ''}${v.toFixed(2)} ms`;
};

const parseServerLines = (raw: string): string[] =>
  Array.from(new Set(raw.split(/[\n,\s]+/).map((s) => s.trim()).filter(Boolean)));

export const NtpManagerSection: React.FC<{
  busy?: boolean;
  privacyMask?: boolean;
  onRefreshStatus?: () => void;
}> = ({ busy = false, privacyMask = false, onRefreshStatus }) => {
  const { success, toast } = useToast();
  const { isKeyBusy, isBusy, run } = useAsyncAction();
  const { data: status, loading, refreshing, error, setData, refetch } = useCachedQuery<ClientNTPStatusReport>(
    NTP_STATUS_CACHE_KEY, () => clientApi.getNTPStatus(false),
  );

  const [probeResult, setProbeResult] = useState<ClientNTPClockProbeResult | null>(null);
  const [profile, setProfile] = useState<'balanced' | 'strict'>('balanced');
  const [serversText, setServersText] = useState(DEFAULT_SERVERS.join('\n'));
  const [enableNts, setEnableNts] = useState(false);
  const [serveLan, setServeLan] = useState(true);
  const [dhcpOption42, setDhcpOption42] = useState(false);
  const [interceptLan, setInterceptLan] = useState(false);

  const hydrateForm = (cfg?: ClientNTPConfig) => {
    const nextProf = cfg?.profile === 'strict' ? 'strict' : 'balanced';
    setProfile(nextProf);
    setServersText((cfg?.servers?.length ? cfg.servers : DEFAULT_SERVERS).join('\n'));
    setEnableNts(Boolean(cfg?.enableNts));
    setServeLan(cfg?.serveLan !== false);
    setDhcpOption42(Boolean(cfg?.dhcpOption42));
    setInterceptLan(Boolean(cfg?.interceptLan));
  };

  useEffect(() => {
    if (status?.config) hydrateForm(status.config);
  }, [status]);

  const savedCfg = status?.config;
  const parsedServers = useMemo(() => parseServerLines(serversText), [serversText]);
  const hasChanges = useMemo(() => {
    if (!savedCfg) return false;
    const savedProf = savedCfg.profile === 'strict' ? 'strict' : 'balanced';
    const savedSrvs = (savedCfg.servers?.length ? savedCfg.servers : DEFAULT_SERVERS).join('\n');
    return profile !== savedProf || parsedServers.join('\n') !== savedSrvs ||
      enableNts !== Boolean(savedCfg.enableNts) || serveLan !== (savedCfg.serveLan !== false) ||
      dhcpOption42 !== Boolean(savedCfg.dhcpOption42) || interceptLan !== Boolean(savedCfg.interceptLan);
  }, [savedCfg, profile, parsedServers, enableNts, serveLan, dhcpOption42, interceptLan]);

  const toggling = isKeyBusy('toggle'), saving = isKeyBusy('save'), syncing = isKeyBusy('sync'), probing = isKeyBusy('probe');
  const allBusy = busy || isBusy;

  const applyConfig = (nextEnabled: boolean, actionKey: 'toggle' | 'save') => {
    if (nextEnabled && parsedServers.length === 0) {
      toast('请至少填写一个合法的 NTP 授时源域名或 IP', 'error');
      return;
    }
    const payload: ClientNTPConfig = nextEnabled
      ? { enabled: true, profile, servers: parsedServers, enableNts, serveLan, dhcpOption42: serveLan && dhcpOption42, interceptLan: serveLan && interceptLan }
      : { enabled: false };
    if (nextEnabled && !status?.installed) {
      toast('首次启用将通过系统包管理器自动安装轻量 Chrony，请稍候…', 'info', 6000);
    }
    void run(actionKey, () => clientApi.saveNTPConfig(payload), {
      errorMessage: nextEnabled ? '启用或应用 Chrony 授时失败' : '停用 Chrony 授时失败',
      onSuccess: (res: ClientNTPApplyResponse) => {
        if (res.status) setData(res.status);
        onRefreshStatus?.();
        success(res.message || (nextEnabled ? 'Chrony 高精度授时已应用生效' : 'Chrony 已停用并恢复系统原时钟服务'));
        if (res.warnings?.length) toast(res.warnings.join('；'), 'info', 7000);
      },
    });
  };

  if (loading && !status) return <div className="space-y-4"><CardSkeleton rows={3} /><CardSkeleton rows={4} /></div>;
  if (error && !status) return <SectionCard title="高精度授时加载失败"><ErrorRetryBanner error={error} label="加载失败" onRetry={() => void refetch(false)} /></SectionCard>;
  if (!status) return null;

  const tr = status.tracking;
  const sources: ClientNTPSourceInfo[] = status.sources ?? [];
  const maskedLanIP = status.lanIp ? maskFullIP(status.lanIp, privacyMask) : '';
  const healthBadge = !status.supported
    ? <Badge tone="neutral">当前系统不支持</Badge>
    : status.running
      ? status.synchronized
        ? <Badge tone="ok" dot>运行中 · 已锁相</Badge>
        : <Badge tone="accent" dot>运行中 · 采样收敛中</Badge>
      : status.installed
        ? <Badge tone="neutral">已安装 · 未启用</Badge>
        : <Badge tone="neutral">未安装（按需自动安装）</Badge>;

  return (
    <div className="space-y-4">
      <SectionCard title="高精度局域网授时 (Chrony 多源滤波)" icon={<Clock className="w-4 h-4 text-emerald-400" />}
        subtitle="默认关闭零负担 · 开启后自动安装轻量 Chrony，过滤 GPON 上行排队毛刺并拟合晶振漂移"
        actions={<div className="flex items-center gap-2 flex-wrap">{healthBadge}<Button size="xs" variant="secondary" loading={refreshing} disabled={allBusy} icon={<RefreshCw className="w-3 h-3" />} onClick={() => void refetch(true)}>刷新</Button></div>}>
        <div className="space-y-3">
          {!status.hardwareEligible && status.hardwareWarning && (
            <InfoBanner tone="warn" icon={<AlertTriangle className="w-4 h-4 text-amber-400" />} title="硬件资源预警">{status.hardwareWarning}</InfoBanner>
          )}
          <ToggleRow
            icon={<Zap className="w-4 h-4 text-emerald-400" />}
            title="启用 Chrony 高精度多源滤波授时"
            badge={status.version ? <Badge tone="neutral">v{status.version}{status.supportsNts ? ' +NTS' : ''}</Badge> : status.packageManager ? <Badge tone="neutral">{status.packageManager}</Badge> : undefined}
            description={status.enabled
              ? `当前托管服务：${status.serviceName || 'chronyd'}（关闭时自动恢复 ${status.prevService || '系统原有时钟服务'}）`
              : `当前系统时钟：${status.activeSystemClock || '系统默认'}。开启后将自动接管并避免与原服务冲突。`}
            checked={status.enabled}
            disabled={!status.supported || allBusy || (!status.installed && !status.hardwareEligible)}
            tone="emerald"
            extra={toggling ? <span className="text-[11px] text-emerald-400">正在{status.enabled ? '恢复原服务' : '安装并应用'}…</span> : undefined}
            onChange={(next) => applyConfig(next, 'toggle')}
          />

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <div className="text-[11px] text-secondary flex flex-wrap items-center gap-2">
              {probeResult ? (
                <span>SNTP 实测（<code className="font-mono text-primary">{probeResult.server}</code>）：偏移 <strong className="font-mono text-emerald-300">{fmtMs(probeResult.offsetMs, true)}</strong> · RTT {probeResult.rttMs.toFixed(1)} ms</span>
              ) : (
                <span>可先执行一次零依赖公网 SNTP 测偏，对比开启 Chrony 前后的时钟精度变化</span>
              )}
            </div>
            <div className="flex items-center gap-2 flex-wrap">
              <Button size="xs" variant="secondary" loading={probing} disabled={allBusy} icon={<Activity className="w-3 h-3" />}
                onClick={() => void run('probe', () => clientApi.probeNTPClock(), { errorMessage: 'SNTP 测偏失败', onSuccess: (r) => { setProbeResult(r.probe); success(`SNTP 测偏完成：${fmtMs(r.probe.offsetMs, true)}`); } })}>
                SNTP 测偏
              </Button>
              {status.running && (
                <Button size="xs" variant="secondary" loading={syncing} disabled={allBusy} icon={<Sparkles className="w-3 h-3" />}
                  onClick={() => void run('sync', () => clientApi.forceNTPSync(), { errorMessage: '立即校准失败', onSuccess: (r) => { if (r.status) setData(r.status); success(r.message || '已触发立即步进校准'); } })}>
                  立即校准 (makestep)
                </Button>
              )}
            </div>
          </div>
        </div>
      </SectionCard>

      {status.running && (
        <SectionCard title="实时授时精度与多源共识" icon={<Radio className="w-4 h-4 text-sky-400" />}
          actions={<Badge tone={status.consensusReached ? 'ok' : 'warn'}>{status.consensusReached ? `共识正常 (${status.syncedSources}/${status.totalSources})` : `采样中 (${status.syncedSources}/${status.totalSources})`}</Badge>}>
          <div className="space-y-4">
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
              <StatTile label="当前系统偏移" value={tr ? fmtMs(tr.systemOffsetMs, true) : '-'} sub={tr?.refName ? `参考源: ${tr.refName} (S${tr.stratum})` : '等待样本收敛'} toneClass={tr?.synchronized ? 'text-emerald-300' : 'text-amber-300'} icon={<Clock className="w-3.5 h-3.5 text-emerald-400" />} />
              <StatTile label="RMS 平均抖动" value={tr ? fmtMs(tr.rmsOffsetMs) : '-'} sub={tr ? `根延迟 ${tr.rootDelayMs.toFixed(1)} ms` : undefined} icon={<Activity className="w-3.5 h-3.5 text-sky-400" />} />
              <StatTile label="本地晶振漂移率" value={tr ? `${tr.freqPpm.toFixed(2)} ppm` : '-'} sub={tr ? `误差半径 ±${tr.rootDispersionMs.toFixed(2)} ms` : undefined} icon={<Cpu className="w-3.5 h-3.5 text-cyan-400" />} />
              <StatTile label="抗毛刺 / 异常剔除" value={`${status.syncedSources} / ${status.totalSources}`} sub={status.rejectedSources > 0 ? `已自动剔除 ${status.rejectedSources} 个异常/抖动源` : '全部活跃源相位一致'} toneClass={status.consensusReached ? 'text-emerald-300' : 'text-amber-300'} icon={<CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />} />
            </div>

            {sources.length > 0 && (
              <div className="overflow-x-auto rounded-xl border border-subtle bg-surface2/40">
                <table className="w-full text-left text-xs">
                  <thead className="bg-surface2 text-secondary border-b border-subtle">
                    <tr>
                      <th className="px-3 py-2 font-medium">授时源</th>
                      <th className="px-3 py-2 font-medium">共识状态</th>
                      <th className="px-3 py-2 font-medium">层级 / 周期</th>
                      <th className="px-3 py-2 font-medium">可达率</th>
                      <th className="px-3 py-2 font-medium">相位偏移</th>
                      <th className="px-3 py-2 font-medium">误差边界</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-subtle/60 font-mono">
                    {sources.map((src) => (
                      <tr key={src.name} className="hover:bg-surface2/50">
                        <td className="px-3 py-2 text-primary font-semibold">{src.name}</td>
                        <td className="px-3 py-2 font-sans"><Badge tone={SOURCE_STATE_TONE[src.state] || 'neutral'}>{src.stateLabel || src.state}</Badge></td>
                        <td className="px-3 py-2 text-secondary">S{src.stratum} · {src.pollSec}s</td>
                        <td className="px-3 py-2 text-secondary">{src.reachPercent}%</td>
                        <td className="px-3 py-2 text-primary">{fmtMs(src.offsetMs, true)}</td>
                        <td className="px-3 py-2 text-secondary">±{fmtMs(src.errorMarginMs)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </SectionCard>
      )}

      <SectionCard title="滤波策略与局域网授时分发" icon={<Server className="w-4 h-4 text-cyan-400" />}
        subtitle="通过 maxdelay + maxdelayratio 自动丢弃 GPON 排队延迟毛刺包，并严格仅向内网私网段开放授时">
        <div className="space-y-4">
          <OptionCardGrid<'balanced' | 'strict'>
            cols={2}
            selectedKey={profile}
            savedKey={savedCfg?.profile === 'strict' ? 'strict' : 'balanced'}
            disabled={allBusy}
            onSelect={setProfile}
            options={[
              {
                key: 'balanced',
                title: '标准稳健滤波（推荐）',
                tag: 'maxdelay 60ms',
                icon: <Shield className="w-4 h-4 text-emerald-400" />,
                desc: '容忍跨运营商轻微抖动（RTT <= 60ms 且 <= 最小延迟 1.5 倍），要求至少 2 个源共识，家庭宽带不断同步。',
                footer: 'minsources 2 · maxdelay 0.06 · maxdelayratio 1.5',
              },
              {
                key: 'strict',
                title: '激进极低抖动',
                tag: 'maxdelay 30ms',
                icon: <Zap className="w-4 h-4 text-amber-400" />,
                desc: '严格丢弃 > 30ms 的回包，要求 3 源共识投票；适合光纤同省低延迟环境，跨网晚高峰可能触发重采。',
                footer: 'minsources 3 · maxdelay 0.03 · maxdelayratio 1.5',
              },
            ]}
          />

          <FormField
            label={<div className="flex items-center justify-between gap-2"><span>上游国内法定与 BGP Anycast 授时源（每行一个域名或 IP）</span><Button type="button" size="xs" variant="ghost" icon={<RotateCcw className="w-3 h-3" />} onClick={() => setServersText(DEFAULT_SERVERS.join('\n'))}>恢复默认 5 源</Button></div>}
            hint="默认直连中科院国家授时中心、阿里云、腾讯云与清华 TUNA；搭配 TProxy UDP 123 直连旁路，不绕行代理。"
          >
            <textarea rows={4} value={serversText} disabled={allBusy} onChange={(e) => setServersText(e.target.value)} className={TEXTAREA_CLS} spellCheck={false} />
          </FormField>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <ToggleRow
              icon={<Globe className="w-4 h-4 text-sky-400" />}
              title="向局域网内网设备提供 NTP 服务"
              description={maskedLanIP ? `仅放行 RFC1918 私网 / Tailscale 网段，严禁公网暴露。内网设备可指向 ${maskedLanIP}` : '仅放行私网网段与本地回环，严禁公网暴露防放大攻击。'}
              extra={status.lanIp && !privacyMask ? <CopyButton text={status.lanIp} label="复制 IP" toastMsg="已复制路由器 NTP 服务器 IP" copyFn={copyPlainText} /> : undefined}
              checked={serveLan}
              disabled={allBusy}
              onChange={setServeLan}
            />
            <ToggleRow
              icon={<Shield className="w-4 h-4 text-violet-400" />}
              title="追加加密 NTS 防篡改校验源"
              badge={<Badge tone="neutral">可选</Badge>}
              description="追加 time.cloudflare.com (NTS)。OpenWrt 轻量版 chrony 不含 +NTS 时将自动跳过保障启动。"
              checked={enableNts}
              disabled={allBusy}
              onChange={setEnableNts}
            />
          </div>

          {serveLan && (
            <div className="space-y-3">
              <ToggleRow
                icon={<Server className="w-4 h-4 text-emerald-400" />}
                title="OpenWrt DHCP Option 42 自动下发内网 NTP"
                description="通过 dnsmasq 向新接入的局域网设备通告本路由器作为首选 NTP 服务器（非 OpenWrt 环境自动跳过）。"
                checked={dhcpOption42}
                disabled={allBusy}
                onChange={setDhcpOption42}
              />
              <CollapsibleBox title="进阶：局域网 UDP 123 透明重定向（默认关闭）" badge={interceptLan ? <Badge tone="warn">已开启</Badge> : <Badge tone="neutral">不建议轻易开启</Badge>}>
                <div className="space-y-2.5">
                  <InfoBanner tone="warn" icon={<AlertTriangle className="w-4 h-4 text-amber-400" />} title="注意兼容性边界">
                    开启后将在防火墙 Prerouting 将内网设备发往公网的 UDP 123 请求透明劫持至本机 Chrony（已严格排除路由器本机 Output 防自锁）。部分使用 NTS/加密校时的终端可能会出现校验异常。
                  </InfoBanner>
                  <ToggleRow title="强制劫持局域网出站 UDP 123 至本机 Chrony" checked={interceptLan} disabled={allBusy} tone="sky" onChange={setInterceptLan} />
                </div>
              </CollapsibleBox>
            </div>
          )}

          <SaveFooterBar
            statusNode={status.enabled ? '修改策略后将即时校验 chronyd -p 并原子热应用生效' : '保存参数并自动启用 Chrony 高精度授时'}
            hasChanges={hasChanges || !status.enabled}
            saving={saving}
            disabled={allBusy}
            saveLabel={status.enabled ? '保存并应用 NTP 策略' : '保存并启用 Chrony'}
            onReset={() => hydrateForm(savedCfg)}
            onSave={() => applyConfig(true, 'save')}
          />
        </div>
      </SectionCard>
    </div>
  );
};
