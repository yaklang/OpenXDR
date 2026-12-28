package devices

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"strings"
	"sync"
)

// ouiData IEEE 公开的厂商前缀表（MA-L），每行「前缀 厂商」；取自 Debian ieee-data 20260625，IEEE 不主张版权
//
//go:embed oui.txt.gz
var ouiData []byte

var ouiTable = sync.OnceValue(func() map[string]string {
	out := map[string]string{}
	z, err := gzip.NewReader(bytes.NewReader(ouiData))
	if err != nil {
		return out
	}
	for s := bufio.NewScanner(z); s.Scan(); {
		if prefix, name, ok := strings.Cut(s.Text(), " "); ok {
			out[prefix] = name
		}
	}
	return out
})

// vendorOf 网卡厂商。本地管理的 MAC（随机地址、手工指定、多数虚拟网卡）不在表里，返回空
func vendorOf(mac string) string {
	if strings.HasPrefix(mac, "52:54:00:") {
		return "QEMU/KVM"
	}
	if len(mac) < 8 {
		return ""
	}
	return ouiTable()[strings.ReplaceAll(mac[:8], ":", "")]
}
