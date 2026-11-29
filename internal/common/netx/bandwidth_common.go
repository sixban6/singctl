// 文件职责：提供可注入桩函数的上下行带宽折算与 Hysteria2 推荐参数计算（支持标准版与 lite 精简版共享契约）。
package netx

import (
	"fmt"
	"time"
)

var SpeedTestFn = defaultSpeedTest

func MeasureHy2Bandwidth() (up, down int, err error) {
	upMbps, downMbps, latency, _, err := SpeedTestFn()
	if err != nil {
		return 0, 0, err
	}
	up, down = max(int(upMbps*0.8), 5), max(int(downMbps*0.9), 20)
	fmt.Printf("\n===========================================================\n                 🚀 测速结果 (Speedtest.net)                 \n===========================================================\n"+
		"  ⬇️  下行带宽 (Download) :  \033[1;32m%8.2f Mbps\033[0m (建议 hy2.down: %d Mbps)\n"+
		"  ⬆️  上行带宽 (Upload)   :  \033[1;32m%8.2f Mbps\033[0m (建议 hy2.up  : %d Mbps)\n"+
		"  ⏳  网络延迟 (Ping)     :  \033[1;33m%8s\033[0m\n===========================================================\n",
		downMbps, down, upMbps, up, latency.Round(time.Millisecond))
	return up, down, nil
}

func RunSpeedTest() error {
	up, down, err := MeasureHy2Bandwidth()
	if err != nil {
		return err
	}
	fmt.Printf("\n💡 提示: 您可以根据上述测试结果, 修改配置中的带宽参数:\n\033[0;36m      # singctl.yaml\n      hy2:\n        up: %d\n        down: %d\033[0m\n\n", up, down)
	return nil
}
