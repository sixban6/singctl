// 文件职责：提供客户端 WebUI 统一配置修改事务（备份、原子落盘、热生效失败字节级回滚与看门狗通知）、JSON 处理器包装及错误 URL 脱敏。
package webui

import (
	"cmp"
	"errors"
	"net/http"
	"os"
	"regexp"

	"singctl/internal/common/fsx"
	"singctl/internal/common/httpx"
	"singctl/internal/common/redact"
	"singctl/internal/config"
	"singctl/internal/daemon"
)

var urlInTextRe = regexp.MustCompile(`https?://[^\s"'<>]+`)

func sanitizeSubErrorText(err error) string {
	if err == nil {
		return ""
	}
	return urlInTextRe.ReplaceAllStringFunc(err.Error(), redact.MaskURL)
}

func wrapAPIError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := errors.AsType[*httpx.StatusError](err); ok {
		return err
	}
	return httpx.BadRequest(err.Error())
}

func handleJSON(fn func(*http.Request) (any, error)) http.HandlerFunc {
	return httpx.Handle(fn)
}

func handleJSONBody[Req any](allowEmpty bool, fn func(*http.Request, Req) (any, error)) http.HandlerFunc {
	return httpx.HandleBodyWithPrep(nil, httpx.DefaultMaxBodyBytes, allowEmpty, "", fn)
}

func handleJSONBodyLimit[Req any](maxBytes int64, badReqMsg string, fn func(*http.Request, Req) (any, error)) http.HandlerFunc {
	return httpx.HandleBodyWithPrep(nil, maxBytes, false, badReqMsg, fn)
}

func handleAuditBody[Req any](guard func(*http.Request) error, maxBytes int64, fn func(*http.Request, Req) (any, error)) http.HandlerFunc {
	inner := handleJSONBodyLimit(maxBytes, "无效的 JSON 请求体", fn)
	return func(w http.ResponseWriter, r *http.Request) {
		if guard != nil {
			if err := guard(r); err != nil {
				httpx.WriteError(w, err)
				return
			}
		}
		inner(w, r)
	}
}

type configTxOptions struct {
	SyncAdGuard   bool
	InvalidateIOS bool
	SaveErrPrefix string
	LiveApply     func(cfg *config.Config) error
}

func (s *Server) updateConfigTx(opts configTxOptions, mutate func(cfg *config.Config) error) (*config.Config, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()

	cfgPath := configPathFor(s)
	origBytes, origReadErr := os.ReadFile(cfgPath)
	cfg := s.loadMutableConfig()
	if err := mutate(cfg); err != nil {
		return nil, wrapAPIError(err)
	}
	if err := backupConfig(cfgPath); err != nil {
		return nil, httpx.Internal("备份配置失败: " + err.Error())
	}
	if err := s.saveConfig(cfg); err != nil {
		return nil, httpx.Internal(cmp.Or(opts.SaveErrPrefix, "保存配置失败: ") + err.Error())
	}
	if opts.InvalidateIOS || opts.SyncAdGuard {
		s.invalidateIOSCache()
	}
	if opts.LiveApply != nil {
		if applyErr := opts.LiveApply(cfg); applyErr != nil {
			s.rollbackSavedConfigFile(cfgPath, origBytes, origReadErr)
			return nil, wrapAPIError(applyErr)
		}
	}
	if opts.SyncAdGuard {
		s.syncAdGuardSubWhitelistAsync(cfg)
	}
	_ = daemon.NotifyReload()
	return cfg, nil
}

func (s *Server) rollbackSavedConfigFile(cfgPath string, origBytes []byte, origReadErr error) {
	if cfgPath == "" {
		return
	}
	if origReadErr == nil {
		_ = fsx.WriteAtomic0600(cfgPath, origBytes)
	} else if os.IsNotExist(origReadErr) {
		_ = os.Remove(cfgPath)
	}
	s.invalidateConfigStore()
}

func (s *Server) savePartialConfig(syncAdGuard bool, mutate func(cfg *config.Config) error) error {
	_, err := s.updateConfigTx(configTxOptions{SyncAdGuard: syncAdGuard}, mutate)
	return err
}
