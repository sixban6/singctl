import { useCallback, useEffect, useRef, useState } from 'react';
import {
  CLIENT_INVALIDATE_EVENT, ClientInvalidateScope, errorMessage, peekCachedQuery,
  prefetchCachedQuery, useAsyncAction, useVisibilityInterval, writeCachedQuery,
} from '../../../hooks';
import { useToast } from '../../../ui';
import { clientApi } from '../../api';
import { ADGUARD_OVERVIEW_CACHE_KEY, ADGUARD_PROBE_CACHE_KEY } from '../../cacheKeys';
import {
  AdGuardCredentialsResponse, ClientStatusResponse, DNSConfigPreviewResponse,
  DNSEnginePreference, DNSOverviewSnapshot, DNSUpstreamMode, UpstreamProbeReport,
} from '../../types';
import { getEngineDisplayName, getStatusDNS, isPureIPUpstreamAddress, resolveActiveEngine, resolveDNSCapabilities } from './adguardHelpers';

export function useAdGuardController(active: boolean, status: ClientStatusResponse | null, onRefreshStatus: () => void) {
  const { success, error, warn } = useToast();
  const { isKeyBusy, run } = useAsyncAction();
  const [snap, setSnap] = useState<DNSOverviewSnapshot | null>(() => peekCachedQuery<DNSOverviewSnapshot>(ADGUARD_OVERVIEW_CACHE_KEY) ?? null);
  const [loading, setLoading] = useState(() => !peekCachedQuery<DNSOverviewSnapshot>(ADGUARD_OVERVIEW_CACHE_KEY));
  const [switchingEngine, setSwitchingEngine] = useState<DNSEnginePreference | null>(null);
  const [probe, setProbe] = useState<UpstreamProbeReport | null>(() => peekCachedQuery<UpstreamProbeReport>(ADGUARD_PROBE_CACHE_KEY) ?? null);
  const pauseDeadlineRef = useRef(0);
  const [pauseRemainSec, setPauseRemainSec] = useState(() => {
    const c = peekCachedQuery<DNSOverviewSnapshot>(ADGUARD_OVERVIEW_CACHE_KEY);
    return c && !c.protectionEnabled && c.protectionDisabledDurationMs && c.protectionDisabledDurationMs > 0 ? Math.ceil(c.protectionDisabledDurationMs / 1000) : 0;
  });
  const [credOpen, setCredOpen] = useState(false);
  const [credData, setCredData] = useState<AdGuardCredentialsResponse | null>(null);
  const [configPreview, setConfigPreview] = useState<DNSConfigPreviewResponse | null>(null);
  const [configPreviewError, setConfigPreviewError] = useState<string | null>(null);

  const mutating = isKeyBusy('mutate');
  const probing = isKeyBusy('probe');
  const savingUpstreams = isKeyBusy('upstreams');
  const credLoading = isKeyBusy('cred');
  const resettingPwd = isKeyBusy('resetPwd');
  const configPreviewLoading = isKeyBusy('preview');

  const applySnapshot = useCallback((res: DNSOverviewSnapshot) => {
    writeCachedQuery(ADGUARD_OVERVIEW_CACHE_KEY, res);
    setSnap(res);
    const ms = !res.protectionEnabled && res.protectionDisabledDurationMs ? res.protectionDisabledDurationMs : 0;
    pauseDeadlineRef.current = ms > 0 ? Date.now() + ms : 0;
    setPauseRemainSec(ms > 0 ? Math.ceil(ms / 1000) : 0);
  }, []);

  const loadOverview = useCallback(async (silent = false) => {
    if (!silent && !peekCachedQuery(ADGUARD_OVERVIEW_CACHE_KEY)) setLoading(true);
    try {
      const res = silent ? await clientApi.getDNSOverview() : (await prefetchCachedQuery(ADGUARD_OVERVIEW_CACHE_KEY, () => clientApi.getDNSOverview())) ?? (await clientApi.getDNSOverview());
      applySnapshot(res);
    } catch (e) { if (!silent) error(errorMessage(e, '加载防劫持 DNS 状态失败')); }
    finally { setLoading(false); }
  }, [applySnapshot, error]);

  const statusDns = getStatusDNS(status);
  useEffect(() => { void loadOverview(Boolean(snap)); /* eslint-disable-next-line react-hooks/exhaustive-deps */ },
    [statusDns?.activeEngine, statusDns?.configuredEngine, statusDns?.installed, statusDns?.running, statusDns?.dnsHealthy, statusDns?.singboxLinked]);

  const prevActiveRef = useRef(active);
  useEffect(() => {
    const became = !prevActiveRef.current && active;
    prevActiveRef.current = active;
    if (!became) return;
    if (pauseDeadlineRef.current > 0) setPauseRemainSec(Math.max(0, Math.ceil((pauseDeadlineRef.current - Date.now()) / 1000)));
    void loadOverview(true);
  }, [active, loadOverview]);

  useEffect(() => {
    const onInv = (ev: Event) => {
      const scope = (ev as CustomEvent<ClientInvalidateScope>).detail;
      if (!scope || scope === 'all' || scope === 'adguard') { setConfigPreview(null); void loadOverview(true); }
    };
    window.addEventListener(CLIENT_INVALIDATE_EVENT, onInv);
    return () => window.removeEventListener(CLIENT_INVALIDATE_EVENT, onInv);
  }, [loadOverview]);

  useVisibilityInterval(() => void loadOverview(true), active && Boolean(snap?.installed) ? 15000 : null);

  useEffect(() => {
    if (!active || pauseRemainSec <= 0) return;
    if (pauseDeadlineRef.current <= 0) pauseDeadlineRef.current = Date.now() + pauseRemainSec * 1000;
    const t = window.setInterval(() => {
      const rem = Math.max(0, Math.ceil((pauseDeadlineRef.current - Date.now()) / 1000));
      setPauseRemainSec(rem);
      if (rem <= 0) { pauseDeadlineRef.current = 0; window.setTimeout(() => void loadOverview(true), 500); }
    }, 1000);
    return () => window.clearInterval(t);
  }, [active, pauseRemainSec, loadOverview]);

  const runProbe = useCallback(async (silent = false) => {
    await run('probe', () => clientApi.probeDNSUpstream(), {
      silentError: silent,
      errorMessage: '探测失败',
      onSuccess: (res) => {
        writeCachedQuery(ADGUARD_PROBE_CACHE_KEY, res);
        setProbe(res);
        if (!silent) {
          if (res.healthy && res.fastestUpstream) success(`实测完成：当前最快为 ${res.fastestName || res.fastestUpstream} (${res.fastestLatencyMs}ms)${res.latencyMs ? ` · 端到端 ${res.latencyMs}ms` : ''}`);
          else if (res.healthy) success(`加密上游解析正常：${res.domain} → ${res.resolved} (${res.latencyMs}ms)`);
          else error(res.error || '上游解析探测异常');
        }
      },
    });
  }, [run, success, error]);

  const prevEngineRef = useRef<string | undefined>(snap?.activeEngine);
  useEffect(() => {
    if (!active || !snap) return;
    const cur = resolveActiveEngine(snap), changed = Boolean(prevEngineRef.current && prevEngineRef.current !== cur);
    prevEngineRef.current = cur;
    if (changed) { setConfigPreview(null); if (snap.installed && snap.dnsHealthy && !probing) void runProbe(true); return; }
    if (snap.installed && snap.dnsHealthy && !probe && !probing) void runProbe(true);
  }, [active, snap, probe, probing, runProbe]);

  const runMutation = async <T,>(fn: () => Promise<T>, okMsg: string | ((r: T) => string), errMsg: string, reload = true): Promise<boolean> =>
    (await run('mutate', fn, {
      errorMessage: errMsg,
      onSuccess: async (res) => {
        success(typeof okMsg === 'function' ? okMsg(res) : okMsg);
        if (reload) await loadOverview(true);
      },
    })) !== undefined;

  const handleSwitchEngine = async (engine: DNSEnginePreference, forceLowMemory = false): Promise<boolean> => {
    setSwitchingEngine(engine);
    try {
      const res = await clientApi.switchDNSEngine({ engine, forceLowMemory });
      if (res.overview) applySnapshot(res.overview);
      const targetName = getEngineDisplayName(res.activeEngine || (engine === 'auto' ? snap?.recommendedEngine : engine));
      const migrated = res.migratedItems?.length ? `（已迁移：${res.migratedItems.join('、')}）` : '';
      success(engine === 'auto' ? `已恢复自动选型，当前活跃引擎：${targetName}${migrated}` : `已零断网切换至 ${targetName}${migrated}`);
      if (res.warnings?.length) warn(res.warnings.join('；'), 6500);
      setConfigPreview(null);
      onRefreshStatus();
      if (!res.overview) await loadOverview(true);
      void runProbe(true);
      return true;
    } catch (e) { error(errorMessage(e, '切换 DNS 引擎失败')); return false; }
    finally { setSwitchingEngine(null); }
  };

  const handleProtection = (enabled: boolean, durationMinutes = 0) => runMutation(
    () => clientApi.setDNSProtection(enabled, durationMinutes),
    enabled ? '已恢复去广告与隐私追踪过滤保护' : durationMinutes > 0 ? `已临时暂停广告过滤 ${durationMinutes} 分钟（防劫持加密解析保持运行，不断网）` : '已暂停广告过滤规则',
    '切换过滤状态失败',
  );

  const handleClearCache = async () => {
    if (await runMutation(() => clientApi.clearDNSCache(), '已清空本地 DNS 缓存', '清空缓存失败', false)) void runProbe(true);
  };

  const handleWhitelist = async (action: 'add' | 'remove', rawDomain: string) => {
    const d = rawDomain.trim();
    return d ? runMutation(() => clientApi.setDNSWhitelist(action, d), action === 'add' ? `已放行域名 ${d}` : `已移出白名单 ${d}`, '更新白名单失败') : false;
  };

  const handleAddRewrite = async (domainRaw: string, answerRaw: string) => {
    const domain = domainRaw.trim(), answer = answerRaw.trim();
    if (!domain || !answer) { error('请填写内网域名与目标 IP / 域名'); return false; }
    return runMutation(() => clientApi.manageDNSRewrite('add', domain, answer), `已添加域名映射：${domain} → ${answer}`, '添加重写失败');
  };

  const handleAddCustomFilter = async (nameRaw: string, urlRaw: string) => {
    const url = urlRaw.trim();
    if (!url) { error('请输入有效的 http:// 或 https:// 规则订阅链接'); return false; }
    return runMutation(() => clientApi.manageDNSFilter({ action: 'add', url, name: nameRaw.trim(), enabled: true }), '已添加并启用自定义过滤规则库', '添加自定义规则库失败');
  };

  const loadConfigPreview = useCallback(async () => {
    setConfigPreviewError(null);
    await run('preview', () => clientApi.fetchDNSConfigPreview(), {
      silentError: true,
      onSuccess: (next) => setConfigPreview(next),
      onError: (e) => setConfigPreviewError(errorMessage(e, '读取生效配置失败')),
    });
  }, [run]);

  const openCredentialsDrawer = async () => {
    setCredOpen(true);
    const caps = resolveDNSCapabilities(snap), tasks: Promise<unknown>[] = [];
    if (caps.hasNativeWebPanel) tasks.push(run('cred', () => clientApi.getDNSCredentials(), { errorMessage: '读取凭据失败', onSuccess: (next) => setCredData(next) }));
    if (caps.hasConfigPreview) tasks.push(loadConfigPreview());
    await Promise.all(tasks);
  };

  const handleResetPassword = async () => (await run('resetPwd', () => clientApi.resetDNSCredentials(), {
    errorMessage: '重置密码失败',
    successMessage: '已生成新的 16 位随机管理密码并热同步生效',
    onSuccess: (next) => { setCredData(next); onRefreshStatus(); },
  })) !== undefined;

  const handleUpdateUpstreams = async (nextList: string[], nextMode?: DNSUpstreamMode, resetDefault = false): Promise<boolean> =>
    (await run('upstreams', () => clientApi.saveDNSUpstreams({ upstreams: resetDefault ? undefined : nextList, upstreamMode: resetDefault ? undefined : nextMode || snap?.upstreamMode, resetDefault }), {
      errorMessage: '保存上游 DNS 配置失败',
      onSuccess: async (res) => {
        if (snap) applySnapshot({ ...snap, upstreams: res.upstreams, upstreamMode: res.upstreamMode, upstreamModeLabel: res.upstreamModeLabel });
        success(resetDefault ? '已恢复默认推荐的纯 IP 加密上游并热生效' : res.notes?.length ? `上游已热生效（${res.notes.join('；')}）` : '加密上游 DNS 配置已热生效');
        await loadOverview(true);
        void runProbe(true);
      },
    })) !== undefined;

  const handleToggleUpstreamPreset = (presetAddr: string) => {
    if (!snap) return;
    const current = (snap.upstreams || []).map((u) => u.address);
    if (current.some((a) => a.toLowerCase() === presetAddr.toLowerCase())) {
      if (current.length <= 1) { error('至少需保留 1 条加密上游 DNS 服务器'); return; }
      const next = current.filter((a) => a.toLowerCase() !== presetAddr.toLowerCase());
      if (next.some((a) => !isPureIPUpstreamAddress(a)) && !next.some(isPureIPUpstreamAddress)) { error('存在域名上游时需保留至少 1 条纯 IP 兜底防冷启动死锁'); return; }
      void handleUpdateUpstreams(next);
    } else void handleUpdateUpstreams([...current, presetAddr]);
  };

  const handleRemoveUpstream = (addr: string) => {
    if (!snap) return;
    const current = (snap.upstreams || []).map((u) => u.address);
    if (current.length <= 1) { error('至少需保留 1 条加密上游 DNS 服务器'); return; }
    void handleUpdateUpstreams(current.filter((a) => a !== addr));
  };

  return {
    snap, loading, mutating, switchingEngine, probe, probing, pauseRemainSec, savingUpstreams,
    credOpen, setCredOpen, credData, credLoading, resettingPwd, configPreview, configPreviewLoading, configPreviewError,
    loadConfigPreview, runProbe, handleSwitchEngine, handleProtection, handleClearCache, handleWhitelist,
    handleAddRewrite,
    handleDeleteRewrite: (domain: string, answer: string) => runMutation(() => clientApi.manageDNSRewrite('delete', domain, answer), `已移除映射 ${domain}`, '删除映射失败'),
    handleFilterToggle: (url: string, name: string, enabled: boolean) => runMutation(() => clientApi.manageDNSFilter({ action: 'toggle', url, name, enabled }), enabled ? `已启用规则库：${name}` : `已停用规则库：${name}`, '切换规则库失败'),
    handleAddCustomFilter,
    handleRemoveCustomFilter: (url: string, name: string) => runMutation(() => clientApi.manageDNSFilter({ action: 'remove', url }), `已移除规则库：${name}`, '移除规则库失败'),
    handleRefreshFilters: () => runMutation(() => clientApi.manageDNSFilter({ action: 'refresh' }), '已在线同步更新全部规则库', '更新规则库失败'),
    openCredentialsDrawer, handleResetPassword, handleUpdateUpstreams, handleToggleUpstreamPreset, handleRemoveUpstream,
  };
}
