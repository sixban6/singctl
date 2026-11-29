// 文件职责：提供零反射 HTTP JSON Handler 泛型包装器、StatusError 状态码映射与防 OOM MaxBytesReader 安全解码。
package httpx

import (
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

const DefaultMaxBodyBytes int64 = 4 << 20

type StatusError struct {
	Code    int
	Message string
	Err     error
}

func (e *StatusError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return http.StatusText(e.Code)
}

func (e *StatusError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func NewStatusError(code int, msg string, err error) *StatusError {
	return &StatusError{Code: code, Message: msg, Err: err}
}
func BadRequest(msg string) error   { return &StatusError{Code: http.StatusBadRequest, Message: msg} }
func Unauthorized(msg string) error { return &StatusError{Code: http.StatusUnauthorized, Message: msg} }
func Forbidden(msg string) error    { return &StatusError{Code: http.StatusForbidden, Message: msg} }
func NotFound(msg string) error     { return &StatusError{Code: http.StatusNotFound, Message: msg} }
func Conflict(msg string) error     { return &StatusError{Code: http.StatusConflict, Message: msg} }
func RateLimited(msg string) error {
	return &StatusError{Code: http.StatusTooManyRequests, Message: msg}
}
func BadGateway(msg string) error { return &StatusError{Code: http.StatusBadGateway, Message: msg} }
func Internal(msg string) error {
	return &StatusError{Code: http.StatusInternalServerError, Message: msg}
}

func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func WriteError(w http.ResponseWriter, err error) {
	if err == nil {
		WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": "unknown error"})
		return
	}
	if se, ok := errors.AsType[*StatusError](err); ok {
		code := se.Code
		if code < 100 || code > 599 {
			code = http.StatusInternalServerError
		}
		WriteJSON(w, code, map[string]string{"error": se.Error()})
		return
	}
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		WriteJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body too large"})
		return
	}
	WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
}

func DecodeJSON[T any](w http.ResponseWriter, r *http.Request, maxBytes int64, allowEmpty bool) (T, error) {
	var zero, out T
	if r == nil || r.Body == nil {
		if allowEmpty {
			return zero, nil
		}
		return zero, BadRequest("empty request body")
	}
	r.Body = http.MaxBytesReader(w, r.Body, cmp.Or(maxBytes, DefaultMaxBodyBytes))
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&out); err != nil {
		if errors.Is(err, io.EOF) && allowEmpty {
			return zero, nil
		}
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return zero, NewStatusError(http.StatusRequestEntityTooLarge, "request body too large", err)
		}
		return zero, NewStatusError(http.StatusBadRequest, "invalid JSON request body", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return zero, NewStatusError(http.StatusRequestEntityTooLarge, "request body too large", err)
		}
		return zero, BadRequest("unexpected trailing data after JSON body")
	}
	return out, nil
}

func Handle[Resp any](fn func(r *http.Request) (Resp, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		resp, err := fn(r)
		if err != nil {
			WriteError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, resp)
	}
}

func HandleBody[Req, Resp any](fn func(r *http.Request, req Req) (Resp, error)) http.HandlerFunc {
	return handleBodyWithMode(false, fn)
}

func HandleBodyAllowEmpty[Req, Resp any](fn func(r *http.Request, req Req) (Resp, error)) http.HandlerFunc {
	return handleBodyWithMode(true, fn)
}

func handleBodyWithMode[Req, Resp any](allowEmpty bool, fn func(r *http.Request, req Req) (Resp, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		req, err := DecodeJSON[Req](w, r, DefaultMaxBodyBytes, allowEmpty)
		if err != nil {
			WriteError(w, err)
			return
		}
		resp, err := fn(r, req)
		if err != nil {
			WriteError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, resp)
	}
}
