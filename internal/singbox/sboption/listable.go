// 文件职责：实现兼容 JSON 单值与数组双态无损编解码的泛型切片 Listable[T]。
package sboption

import (
	"bytes"
	"encoding/json"
	"slices"
)

// Listable 兼容单标量与数组双态字段，未修改形态时按原形态无损序列化回写。
type Listable[T any] struct {
	Items  []T
	Scalar bool
}

func ListOf[T any](items ...T) Listable[T] {
	if len(items) == 0 {
		return Listable[T]{}
	}
	return Listable[T]{Items: slices.Clone(items)}
}

func ScalarOf[T any](v T) Listable[T] { return Listable[T]{Items: []T{v}, Scalar: true} }
func (l Listable[T]) IsZero() bool    { return len(l.Items) == 0 }
func (l Listable[T]) IsEmpty() bool   { return len(l.Items) == 0 }
func (l Listable[T]) Len() int        { return len(l.Items) }
func (l Listable[T]) Slice() []T      { return l.Items }

func (l Listable[T]) Clone() Listable[T] {
	if len(l.Items) == 0 {
		return Listable[T]{}
	}
	return Listable[T]{Items: slices.Clone(l.Items), Scalar: l.Scalar}
}

func (l *Listable[T]) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*l = Listable[T]{}
		return nil
	}
	if trimmed[0] == '[' {
		var arr []T
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return err
		}
		l.Items, l.Scalar = arr, false
		return nil
	}
	var single T
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return err
	}
	l.Items, l.Scalar = []T{single}, true
	return nil
}

func (l Listable[T]) MarshalJSON() ([]byte, error) {
	if len(l.Items) == 0 {
		return []byte("null"), nil
	}
	if l.Scalar && len(l.Items) == 1 {
		return json.Marshal(l.Items[0])
	}
	return json.Marshal(l.Items)
}
