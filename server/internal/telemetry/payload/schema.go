package payload

import _ "embed"

// SchemaJSON 内嵌的 v1 JSON Schema 原文，供 telemetryd 与外部消费者校验。
//
//go:embed schema.json
var SchemaJSON []byte
