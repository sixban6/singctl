//go:build lite

// 文件职责：在 -tags lite 纯客户端精简版中提供零重依赖的 RunReturnRoute 占位桩，保证 serverweb 跨标签测试可编译。
package netdiag

import (
	"context"
	"errors"
)

// RunReturnRoute 在 -tags lite 纯客户端精简版中不支持 VPS 服务端三网回程探测。
func RunReturnRoute(_ context.Context, _ int) (*ReturnSummary, error) {
	return nil, errors.New("SingCtl -lite 不含 VPS 服务端三网回程探测")
}

// EvaluateBestISPs 为 -tags lite 下的极薄兼容占位。
func EvaluateBestISPs(_ []ReturnHopResult) []ISPType { return nil }

// BuildReturnSummaryText 为 -tags lite 下的极薄兼容占位。
func BuildReturnSummaryText(_ []ReturnHopResult, _ []ISPType) string { return "" }
