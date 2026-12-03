// 文件职责：提供客户端行为审计「手动同人多设备归属分组」的查询、增改、一键关联与解绑/解散 HTTP API 处理器。
package webui

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"singctl/internal/common/httpx"
)

func (s *Server) handleAuditProfilePersonsGet(r *http.Request) (any, error) {
	if err := s.auditGuardErr(r, "read", 180, "请求过于频繁或触发反爬虫保护，请稍后再试"); err != nil {
		return nil, err
	}
	cfg := s.readConfigOrEmpty()
	return map[string]any{
		"persons": cfg.Audit.ClonePersons(),
	}, nil
}

func (s *Server) handleAuditProfilePersonUpsertPost(r *http.Request, req struct {
	ID        string   `json:"id,omitempty"`
	Name      string   `json:"name"`
	DeviceIPs []string `json:"deviceIps"`
}) (any, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()

	cfg := s.loadMutableConfig()
	person, err := cfg.Audit.UpsertPersonGroup(req.ID, req.Name, req.DeviceIPs)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	if err := s.saveConfig(cfg); err != nil {
		return nil, httpx.Internal("保存同人分组失败: " + err.Error())
	}
	s.invalidateAuditCache()
	return map[string]any{
		"ok":      true,
		"person":  person,
		"persons": cfg.Audit.ClonePersons(),
		"message": fmt.Sprintf("已保存同人分组「%s」（%d 台设备）", person.Name, len(person.DeviceIPs)),
	}, nil
}

func (s *Server) handleAuditProfilePersonLinkPost(r *http.Request, req struct {
	IPA  string `json:"ipA"`
	IPB  string `json:"ipB"`
	Name string `json:"name,omitempty"`
}) (any, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()

	cfg := s.loadMutableConfig()
	person, err := cfg.Audit.LinkPersonDevices(req.IPA, req.IPB, req.Name)
	if err != nil {
		return nil, httpx.BadRequest(err.Error())
	}
	if err := s.saveConfig(cfg); err != nil {
		return nil, httpx.Internal("保存同人设备关联失败: " + err.Error())
	}
	s.invalidateAuditCache()
	return map[string]any{
		"ok":      true,
		"person":  person,
		"persons": cfg.Audit.ClonePersons(),
		"message": fmt.Sprintf("已关联为同一人「%s」（%d 台设备）", person.Name, len(person.DeviceIPs)),
	}, nil
}

func validatePersonDeleteIP(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.Contains(s, "/") {
		return "", httpx.BadRequest("请提供有效的设备 IP 地址")
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return "", httpx.BadRequest("请提供有效的设备 IP 地址")
	}
	return addr.Unmap().String(), nil
}

func (s *Server) handleAuditProfilePersonDelete(r *http.Request, req struct {
	ID            string   `json:"id,omitempty"`
	DeviceIP      string   `json:"deviceIp,omitempty"`
	AssociatedIPs []string `json:"associatedIps,omitempty"`
}) (any, error) {
	targetID := strings.TrimSpace(req.ID)
	var ips []string
	if targetID == "" {
		if raw := strings.TrimSpace(req.DeviceIP); raw != "" {
			norm, err := validatePersonDeleteIP(raw)
			if err != nil {
				return nil, err
			}
			ips = append(ips, norm)
		}
		for _, raw := range req.AssociatedIPs {
			if strings.TrimSpace(raw) == "" {
				continue
			}
			norm, err := validatePersonDeleteIP(raw)
			if err != nil {
				return nil, err
			}
			ips = append(ips, norm)
		}
		if len(ips) == 0 {
			return nil, httpx.BadRequest("请提供分组 id 或设备 deviceIp")
		}
	}

	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()

	cfg := s.loadMutableConfig()
	var removed bool
	if targetID != "" {
		removed = cfg.Audit.DeletePersonGroup(targetID)
	} else {
		removed = cfg.Audit.UnbindPersonDevice(ips...)
	}
	if removed {
		if err := s.saveConfig(cfg); err != nil {
			return nil, httpx.Internal("保存同人分组变更失败: " + err.Error())
		}
		s.invalidateAuditCache()
	}

	msg := "该设备当前未归属任何同人分组"
	if targetID != "" {
		if removed {
			msg = "已解散该同人分组"
		} else {
			msg = "未找到对应的同人分组"
		}
	} else if removed {
		msg = "已解除该设备的同人归属"
	}
	return map[string]any{
		"ok":      true,
		"removed": removed,
		"persons": cfg.Audit.ClonePersons(),
		"message": msg,
	}, nil
}
