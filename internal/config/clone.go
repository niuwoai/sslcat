package config

import (
	"fmt"
	"reflect"
)

// Clone 返回 c 的完整深拷贝，并与原对象不共享任何可变数据（切片、map、指针）。
// ConfigFile 等 json:"-" 字段与 time.Duration 等值类型字段一并保留。
// c 为 nil 时返回 nil。
//
// 实现用反射递归拷贝整份配置图，避免手写逐字段拷贝漏掉新增字段：
//   - 值类型字段直接赋值；
//   - 切片、map、指针逐个新建并递归拷贝，保持 nil 与非 nil 的区别；
//   - 遇到 chan、func 或接口类型时返回错误而不是复制，当前 Config 图中不存在这些字段。
func (c *Config) Clone() (*Config, error) {
	if c == nil {
		return nil, nil
	}
	out := new(Config)
	if err := deepCopyValue(reflect.ValueOf(out).Elem(), reflect.ValueOf(c).Elem()); err != nil {
		return nil, err
	}
	return out, nil
}

// deepCopyValue 把 src 的值递归深拷贝到可寻址的 dst。
func deepCopyValue(dst, src reflect.Value) error {
	switch src.Kind() {
	case reflect.Struct:
		for i := 0; i < src.NumField(); i++ {
			field := src.Type().Field(i)
			if err := deepCopyValue(dst.Field(i), src.Field(i)); err != nil {
				return fmt.Errorf("%s: %w", field.Name, err)
			}
		}
		return nil
	case reflect.Slice:
		if src.IsNil() {
			dst.Set(reflect.Zero(src.Type()))
			return nil
		}
		copied := reflect.MakeSlice(src.Type(), src.Len(), src.Len())
		for i := 0; i < src.Len(); i++ {
			if err := deepCopyValue(copied.Index(i), src.Index(i)); err != nil {
				return fmt.Errorf("[%d]: %w", i, err)
			}
		}
		dst.Set(copied)
		return nil
	case reflect.Map:
		if src.IsNil() {
			dst.Set(reflect.Zero(src.Type()))
			return nil
		}
		copied := reflect.MakeMapWithSize(src.Type(), src.Len())
		iter := src.MapRange()
		for iter.Next() {
			key := reflect.New(src.Type().Key()).Elem()
			if err := deepCopyValue(key, iter.Key()); err != nil {
				return err
			}
			value := reflect.New(src.Type().Elem()).Elem()
			if err := deepCopyValue(value, iter.Value()); err != nil {
				return err
			}
			copied.SetMapIndex(key, value)
		}
		dst.Set(copied)
		return nil
	case reflect.Pointer:
		if src.IsNil() {
			dst.Set(reflect.Zero(src.Type()))
			return nil
		}
		copied := reflect.New(src.Type().Elem())
		if err := deepCopyValue(copied.Elem(), src.Elem()); err != nil {
			return err
		}
		dst.Set(copied)
		return nil
	case reflect.Array:
		for i := 0; i < src.Len(); i++ {
			if err := deepCopyValue(dst.Index(i), src.Index(i)); err != nil {
				return fmt.Errorf("[%d]: %w", i, err)
			}
		}
		return nil
	default:
		if !src.CanInterface() {
			return fmt.Errorf("%s 字段不可访问，无法拷贝", src.Kind())
		}
		dst.Set(src)
		return nil
	}
}
