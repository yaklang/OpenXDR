package ent

// sql/execquery：在 ent 事务里执行生成代码表达不了的语句（如 ON CONFLICT），用在 internal/intel/confirm.go
//go:generate go run -mod=mod entgo.io/ent/cmd/ent generate --feature sql/execquery ./schema
