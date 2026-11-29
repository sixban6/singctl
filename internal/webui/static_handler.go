// 文件职责：向客户端 WebUI 暴露共享的预压缩静态资源处理器别名（底层实现复用 httpx.NewStaticHandler）。
package webui

import (
	"io/fs"
	"net/http"

	"singctl/internal/common/httpx"
)

// NewStaticHandler 返回支持 .gz 预压缩内嵌与未压缩双形态的静态资源处理器。
func NewStaticHandler(fsys fs.FS) http.Handler {
	return httpx.NewStaticHandler(fsys)
}
