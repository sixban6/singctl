// 文件职责：内置零依赖高频消费电子 MAC OUI 前缀库与流量特征融合设备身份指纹推理。
package audit

import (
	"cmp"
	"slices"
	"strings"
)

// DeviceFingerprint 描述融合 MAC OUI、主机名与底座流量特征推理出的设备物理身份画像。
type DeviceFingerprint struct {
	Vendor     string   `json:"vendor"`
	OSFamily   string   `json:"osFamily"`
	FormFactor string   `json:"formFactor"`
	Confidence string   `json:"confidence"` // high | medium | low
	Evidence   []string `json:"evidence,omitempty"`
}

type ouiMeta struct {
	Vendor     string
	OSFamily   string
	FormFactor string
}

var builtinOUITable = map[string]ouiMeta{
	// Apple
	"00:03:93": {"Apple", "iOS / macOS", "Apple 终端"},
	"00:0a:95": {"Apple", "macOS / iOS", "Apple 终端"},
	"00:1b:63": {"Apple", "macOS / iOS", "Apple 终端"},
	"00:1e:c2": {"Apple", "macOS / iOS", "Apple 终端"},
	"00:25:00": {"Apple", "macOS / iOS", "Apple 终端"},
	"04:0c:ce": {"Apple", "macOS / iOS", "Apple 终端"},
	"04:db:56": {"Apple", "iOS / macOS", "Apple 终端"},
	"10:dd:b1": {"Apple", "macOS / iOS", "Apple 终端"},
	"14:10:9f": {"Apple", "macOS / iOS", "Apple 终端"},
	"18:af:61": {"Apple", "iOS / macOS", "Apple 终端"},
	"1c:ab:a7": {"Apple", "iOS / macOS", "Apple 终端"},
	"20:ab:37": {"Apple", "iOS / macOS", "Apple 终端"},
	"24:a0:74": {"Apple", "iOS / macOS", "Apple 终端"},
	"28:cf:e9": {"Apple", "macOS / iOS", "Apple 终端"},
	"2c:be:08": {"Apple", "iOS / macOS", "Apple 终端"},
	"34:36:3b": {"Apple", "macOS / iOS", "Apple 终端"},
	"38:f9:d3": {"Apple", "macOS / iOS", "Apple 终端"},
	"3c:15:c2": {"Apple", "macOS / iOS", "Apple 终端"},
	"40:6c:8f": {"Apple", "macOS / iOS", "Apple 终端"},
	"44:d8:84": {"Apple", "iOS / macOS", "Apple 终端"},
	"48:43:7c": {"Apple", "iOS / macOS", "Apple 终端"},
	"4c:57:ca": {"Apple", "iOS / macOS", "Apple 终端"},
	"50:ed:3c": {"Apple", "iOS / macOS", "Apple 终端"},
	"54:26:96": {"Apple", "macOS / iOS", "Apple 终端"},
	"58:55:ca": {"Apple", "iOS / macOS", "Apple 终端"},
	"5c:96:9d": {"Apple", "macOS / iOS", "Apple 终端"},
	"60:03:08": {"Apple", "macOS / iOS", "Apple 终端"},
	"64:76:ba": {"Apple", "macOS / iOS", "Apple 终端"},
	"68:96:7b": {"Apple", "iOS / macOS", "Apple 终端"},
	"6c:40:08": {"Apple", "macOS / iOS", "Apple 终端"},
	"70:56:81": {"Apple", "iOS / macOS", "Apple 终端"},
	"74:e2:f5": {"Apple", "iOS / macOS", "Apple 终端"},
	"78:31:c1": {"Apple", "macOS / iOS", "Apple 终端"},
	"7c:6d:62": {"Apple", "iOS / macOS", "Apple 终端"},
	"80:e6:50": {"Apple", "macOS / iOS", "Apple 终端"},
	"84:38:35": {"Apple", "macOS / iOS", "Apple 终端"},
	"88:66:a5": {"Apple", "iOS / macOS", "Apple 终端"},
	"8c:85:90": {"Apple", "macOS / iOS", "Apple 终端"},
	"90:8d:6c": {"Apple", "iOS / macOS", "Apple 终端"},
	"98:01:a7": {"Apple", "macOS / iOS", "Apple 终端"},
	"9c:20:7b": {"Apple", "iOS / macOS", "Apple 终端"},
	"a4:5e:60": {"Apple", "macOS / iOS", "Apple 终端"},
	"a8:86:dd": {"Apple", "iOS / macOS", "Apple 终端"},
	"ac:bc:32": {"Apple", "macOS / iOS", "Apple 终端"},
	"b0:34:95": {"Apple", "iOS / macOS", "Apple 终端"},
	"b4:18:d1": {"Apple", "iOS / macOS", "Apple 终端"},
	"bc:52:b7": {"Apple", "iOS / macOS", "Apple 终端"},
	"c0:cc:f8": {"Apple", "iOS / macOS", "Apple 终端"},
	"c8:2a:14": {"Apple", "macOS / iOS", "Apple 终端"},
	"d0:03:4b": {"Apple", "iOS / macOS", "Apple 终端"},
	"d4:9a:20": {"Apple", "iOS / macOS", "Apple 终端"},
	"dc:2b:2a": {"Apple", "iOS / macOS", "Apple 终端"},
	"e0:b9:ba": {"Apple", "iOS / macOS", "Apple 终端"},
	"e4:ce:8f": {"Apple", "macOS / iOS", "Apple 终端"},
	"e8:8d:28": {"Apple", "iOS / macOS", "Apple 终端"},
	"f0:18:98": {"Apple", "macOS / iOS", "Apple 终端"},
	"f4:5c:89": {"Apple", "macOS / iOS", "Apple 终端"},
	"f8:1e:df": {"Apple", "macOS / iOS", "Apple 终端"},
	// Xiaomi / Redmi / Mijia
	"04:cf:8c": {"Xiaomi", "MIUI / HyperOS / IoT", "小米/米家终端"},
	"0c:1d:af": {"Xiaomi", "HyperOS / Android", "小米手机/平板"},
	"10:2a:b3": {"Xiaomi", "HyperOS / Android", "小米终端"},
	"14:f6:5a": {"Xiaomi", "HyperOS / Android", "小米手机"},
	"18:59:36": {"Xiaomi", "HyperOS / Android", "小米终端"},
	"28:6c:07": {"Xiaomi", "HyperOS / IoT", "小米/米家终端"},
	"34:80:b3": {"Xiaomi", "HyperOS / Android", "小米手机"},
	"38:a4:ed": {"Xiaomi", "HyperOS / Android", "小米终端"},
	"40:31:3c": {"Xiaomi", "Embedded RTOS", "米家智能设备"},
	"50:64:2b": {"Xiaomi", "HyperOS / IoT", "小米终端"},
	"54:48:e6": {"Xiaomi", "Embedded RTOS", "米家智能设备"},
	"64:09:80": {"Xiaomi", "HyperOS / IoT", "小米终端"},
	"64:cc:2e": {"Xiaomi", "HyperOS / Android", "小米手机"},
	"74:23:44": {"Xiaomi", "HyperOS / Android", "小米手机"},
	"78:11:dc": {"Xiaomi", "Embedded RTOS", "米家智能家居"},
	"7c:49:eb": {"Xiaomi", "Embedded RTOS", "米家智能家居"},
	"8c:be:be": {"Xiaomi", "HyperOS / Android", "小米手机"},
	"9c:99:a0": {"Xiaomi", "HyperOS / Android", "小米手机"},
	"a4:77:33": {"Google", "Embedded / Cast", "Google Nest / Chromecast"},
	"b0:e2:35": {"Xiaomi", "HyperOS / Android", "小米终端"},
	"c4:0b:cb": {"Xiaomi", "HyperOS / Android", "小米手机"},
	"d4:97:0b": {"Xiaomi", "HyperOS / Android", "小米终端"},
	"f0:b4:29": {"Xiaomi", "Embedded RTOS", "米家智能家居"},
	"f8:a4:5f": {"Xiaomi", "HyperOS / Android", "小米手机"},
	// Huawei / Honor
	"00:e0:fc": {"Huawei", "HarmonyOS / EMUI", "华为设备"},
	"04:f9:38": {"Huawei", "HarmonyOS / Android", "华为终端"},
	"10:47:80": {"Huawei", "HarmonyOS / Android", "华为终端"},
	"24:69:a5": {"Huawei", "HarmonyOS / Android", "华为手机/平板"},
	"30:d1:7e": {"Huawei", "HarmonyOS / Android", "华为终端"},
	"48:46:fb": {"Huawei", "HarmonyOS / Android", "华为终端"},
	"54:a5:1b": {"Huawei", "HarmonyOS / Android", "华为终端"},
	"70:8c:b6": {"Huawei", "HarmonyOS / Android", "华为终端"},
	"80:fb:06": {"Huawei", "HarmonyOS / Android", "华为终端"},
	"88:28:b3": {"Huawei", "HarmonyOS / Android", "华为终端"},
	"ac:cf:85": {"Huawei", "HarmonyOS / Android", "华为终端"},
	"c8:d1:5e": {"Huawei", "HarmonyOS / Android", "华为终端"},
	"e4:68:a3": {"Huawei", "HarmonyOS / Android", "华为终端"},
	// Samsung
	"00:12:fb": {"Samsung", "Android / OneUI", "三星终端"},
	"00:15:99": {"Samsung", "Android / OneUI", "三星终端"},
	"14:49:e0": {"Samsung", "Android / OneUI", "三星手机/平板"},
	"24:4b:81": {"Samsung", "Android / OneUI", "三星终端"},
	"34:23:ba": {"Samsung", "Android / OneUI", "三星手机"},
	"50:01:bb": {"Samsung", "Android / OneUI", "三星手机"},
	"84:25:db": {"Samsung", "Android / OneUI", "三星终端"},
	"bc:14:85": {"Samsung", "Android / OneUI", "三星手机"},
	"cc:07:ab": {"Samsung", "Android / OneUI", "三星终端"},
	// Consoles / Gaming
	"04:03:d6": {"Nintendo", "Horizon OS", "Nintendo Switch"},
	"18:2a:7b": {"Nintendo", "Horizon OS", "Nintendo Switch"},
	"40:d2:8a": {"Nintendo", "Horizon OS", "Nintendo 主机"},
	"58:bd:a3": {"Nintendo", "Horizon OS", "Nintendo 主机"},
	"7c:bb:8a": {"Nintendo", "Horizon OS", "Nintendo 主机"},
	"98:b6:e9": {"Nintendo", "Horizon OS", "Nintendo 主机"},
	"dc:68:eb": {"Nintendo", "Horizon OS", "Nintendo Switch"},
	"00:04:1f": {"Sony", "Orbis / PS5 OS", "PlayStation 主机"},
	"00:d9:d1": {"Sony", "Orbis / PS5 OS", "PlayStation 主机"},
	"28:0d:fc": {"Sony", "Orbis / PS5 OS", "PlayStation 主机"},
	"bc:60:a7": {"Sony", "Orbis / PS5 OS", "PlayStation 主机"},
	"f8:46:1c": {"Sony", "Orbis / PS5 OS", "PlayStation 主机"},
	"7c:ed:8d": {"Microsoft", "Xbox OS / Windows", "Xbox / Surface"},
	// IoT / Espressif / Tuya / Aqara / NAS / Routers
	"18:fe:34": {"Espressif", "Embedded IoT", "智能家居传感器/开关"},
	"24:0a:c4": {"Espressif", "Embedded IoT", "ESP32 智能终端"},
	"30:ae:a4": {"Espressif", "Embedded IoT", "ESP32 智能终端"},
	"5c:cf:7f": {"Espressif", "Embedded IoT", "ESP8266 智能设备"},
	"60:01:94": {"Espressif", "Embedded IoT", "ESP 智能终端"},
	"84:f3:eb": {"Espressif", "Embedded IoT", "ESP 智能终端"},
	"a4:cf:12": {"Espressif", "Embedded IoT", "ESP 智能终端"},
	"54:ef:44": {"Lumi / Aqara", "Embedded IoT", "Aqara 智能家居网关"},
	"00:11:32": {"Synology", "DSM (Linux)", "群晖 NAS"},
	"90:09:d0": {"Synology", "DSM (Linux)", "群晖 NAS"},
	"00:08:9b": {"QNAP", "QTS (Linux)", "威联通 NAS"},
	"24:5e:be": {"QNAP", "QTS (Linux)", "威联通 NAS"},
	"b8:27:eb": {"Raspberry Pi", "Raspberry Pi OS (Linux)", "树莓派"},
	"dc:a6:32": {"Raspberry Pi", "Raspberry Pi OS (Linux)", "树莓派"},
	"e4:5f:01": {"Raspberry Pi", "Raspberry Pi OS (Linux)", "树莓派"},
	"2c:f0:5d": {"MSI / PC", "Windows / Linux", "PC 台式机/主板"},
	"00:15:5d": {"Microsoft", "Windows / Hyper-V", "Windows 虚拟机/主机"},
	"00:0c:29": {"VMware", "Linux / Windows", "VMware 虚拟机"},
	"08:00:27": {"VirtualBox", "Linux / Windows", "VirtualBox 虚拟机"},
	"18:e8:29": {"Ubiquiti", "UniFi OS", "Ubiquiti 网络设备"},
	"74:83:c2": {"Ubiquiti", "UniFi OS", "Ubiquiti 网络设备"},
	"fc:ec:da": {"Ubiquiti", "UniFi OS", "Ubiquiti AP/路由"},
	"04:d4:c4": {"ASUS", "Windows / RouterOS", "华硕主机/路由"},
	"50:eb:f6": {"ASUS", "Windows / Linux", "华硕 PC/主板"},
	"00:e0:4c": {"Realtek", "Windows / Linux", "PC 有线网卡终端"},
	"98:fa:9b": {"Lenovo", "Windows / Linux", "联想笔记本/PC"},
	"e8:6a:64": {"Lenovo", "Windows / Linux", "联想笔记本/PC"},
	"d4:be:d9": {"Dell", "Windows / Linux", "戴尔笔记本/工作站"},
	"f8:b1:56": {"Dell", "Windows / Linux", "戴尔笔记本/工作站"},
	"3c:52:82": {"HP", "Windows / Linux", "惠普电脑/打印机"},
	"00:1a:79": {"OPPO / OnePlus", "ColorOS / Android", "OPPO / 一加手机"},
	"a0:57:e3": {"vivo", "OriginOS / Android", "vivo / iQOO 手机"},
}

func isLocallyAdministeredMAC(macNorm string) bool {
	if len(macNorm) < 2 {
		return false
	}
	b := macNorm[1]
	// 第二字符为 2,3,6,7,a,b,e,f 表示本地管理随机 MAC (iOS/Android 隐私 MAC)
	return strings.ContainsRune("2367abef", rune(b))
}

// InferDeviceFingerprint 融合 MAC OUI、主机名与系统底座流量特征推理设备品牌、OS 与形态。
func InferDeviceFingerprint(name, mac, role string, topApps, sysApps []DeviceAppStat) DeviceFingerprint {
	fp := DeviceFingerprint{Confidence: "low"}
	lowerName := strings.ToLower(strings.TrimSpace(name))
	macNorm := strings.ToLower(strings.TrimSpace(mac))

	// 1. MAC OUI 精确匹配
	if len(macNorm) >= 8 {
		prefix := macNorm[:8]
		if meta, ok := builtinOUITable[prefix]; ok {
			fp.Vendor = meta.Vendor
			fp.OSFamily = meta.OSFamily
			fp.FormFactor = meta.FormFactor
			fp.Confidence = "high"
			fp.Evidence = append(fp.Evidence, "MAC OUI 匹配 "+meta.Vendor)
		} else if isLocallyAdministeredMAC(macNorm) {
			fp.Evidence = append(fp.Evidence, "启用了隐私随机 MAC")
		}
	}

	// 2. 底座/应用流量特征协同佐证
	hasApp := func(candidates ...string) bool {
		for _, list := range [][]DeviceAppStat{sysApps, topApps} {
			for _, a := range list {
				for _, cand := range candidates {
					if strings.EqualFold(a.AppName, cand) {
						return true
					}
				}
			}
		}
		return false
	}

	if hasApp("Apple", "iCloud", "Apple Music") {
		fp.Vendor = cmp.Or(fp.Vendor, "Apple")
		if fp.OSFamily == "" {
			if strings.Contains(lowerName, "mac") || strings.Contains(lowerName, "imac") || role == "desktop" {
				fp.OSFamily = "macOS"
				fp.FormFactor = cmp.Or(fp.FormFactor, "Mac 电脑")
			} else {
				fp.OSFamily = "iOS / iPadOS"
				fp.FormFactor = cmp.Or(fp.FormFactor, "iPhone / iPad")
			}
		}
		if fp.Confidence == "low" {
			fp.Confidence = "medium"
		}
		fp.Evidence = append(fp.Evidence, "存在 Apple / iCloud 系统通道")
	}
	if hasApp("Microsoft", "OneDrive") && fp.OSFamily == "" {
		fp.OSFamily = "Windows"
		fp.FormFactor = cmp.Or(fp.FormFactor, "Windows PC")
		if fp.Confidence == "low" {
			fp.Confidence = "medium"
		}
		fp.Evidence = append(fp.Evidence, "存在 Microsoft / Windows Update 通道")
	}
	if hasApp("小米 / 米家") && fp.Vendor == "" {
		fp.Vendor = "Xiaomi"
		fp.OSFamily = cmp.Or(fp.OSFamily, "HyperOS / 米家 IoT")
		fp.Evidence = append(fp.Evidence, "存在米家云通信通道")
	}
	if hasApp("涂鸦智能 Tuya", "智能家居云 (PSmart)") {
		fp.OSFamily = cmp.Or(fp.OSFamily, "Embedded IoT")
		fp.FormFactor = cmp.Or(fp.FormFactor, "智能家居终端")
		fp.Evidence = append(fp.Evidence, "命中 IoT 智能家居云底座")
	}

	// 3. 主机名特征补充
	for _, rule := range []struct {
		kw, vendor, os, form string
	}{
		{"iphone", "Apple", "iOS", "iPhone 手机"},
		{"ipad", "Apple", "iPadOS", "iPad 平板"},
		{"macbook", "Apple", "macOS", "MacBook 笔记本"},
		{"imac", "Apple", "macOS", "iMac 桌面主机"},
		{"appletv", "Apple", "tvOS", "Apple TV"},
		{"pixel", "Google", "Android", "Pixel 手机"},
		{"galaxy", "Samsung", "Android / OneUI", "三星手机/平板"},
		{"switch", "Nintendo", "Horizon OS", "Nintendo Switch"},
		{"ps5", "Sony", "PS5 OS", "PlayStation 5"},
		{"steamdeck", "Valve", "SteamOS (Linux)", "Steam Deck 掌机"},
		{"synology", "Synology", "DSM (Linux)", "群晖 NAS"},
		{"desktop-", "", "Windows", "Windows 台式机"},
		{"laptop-", "", "Windows", "Windows 笔记本"},
	} {
		if strings.Contains(lowerName, rule.kw) {
			fp.Vendor = cmp.Or(fp.Vendor, rule.vendor)
			fp.OSFamily = cmp.Or(fp.OSFamily, rule.os)
			fp.FormFactor = cmp.Or(fp.FormFactor, rule.form)
			if fp.Confidence == "low" {
				fp.Confidence = "medium"
			}
			if !slices.Contains(fp.Evidence, "主机名特征匹配 "+rule.kw) {
				fp.Evidence = append(fp.Evidence, "主机名特征匹配 "+rule.kw)
			}
			break
		}
	}

	if isIOSNameToken(lowerName) {
		fp.Vendor = cmp.Or(fp.Vendor, "Apple")
		fp.OSFamily = cmp.Or(fp.OSFamily, "iOS / iPadOS")
		fp.FormFactor = cmp.Or(fp.FormFactor, "iPhone / iPad")
		if fp.Confidence == "low" {
			fp.Confidence = "medium"
		}
		if !slices.Contains(fp.Evidence, "主机名特征匹配 ios") {
			fp.Evidence = append(fp.Evidence, "主机名特征匹配 ios")
		}
	}

	if fp.FormFactor == "" {
		fp.FormFactor = cmp.Or(map[string]string{
			"desktop": "桌面工作站 / PC",
			"mobile":  "智能手机 / 平板",
			"iot":     "智能家居 / IoT 终端",
			"router":  "下级路由器 / 网关",
		}[role], "局域网未知终端")
	}
	return fp
}

func isIOSNameToken(lowerName string) bool {
	isDelim := func(b byte) bool {
		return b == '-' || b == '_' || b == '.' || b == ' ' || b == '/'
	}
	for i := 0; i+3 <= len(lowerName); i++ {
		if lowerName[i:i+3] != "ios" {
			continue
		}
		leftOK := i == 0 || isDelim(lowerName[i-1])
		rightOK := i+3 == len(lowerName) || isDelim(lowerName[i+3])
		if leftOK && rightOK {
			return true
		}
	}
	return false
}
