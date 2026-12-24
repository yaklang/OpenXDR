package findings

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"openxdr/server/internal/commandgate"
)

// ThinPoolPressureThreshold LVM thin 池数据或元数据容量压力阈值（百分比）。
// 与根分区 95% 不同：常规文件系统有 root 保留块且单目录清理尚有余地；
// LVM thin 池按块精简分配且无保留余量，数据或元数据任一写满即成硬故障，会导致池上所有虚拟机与容器同时写入失败甚至元数据损坏，必须在 85% 提前预警；恢复要求两者均严格低于 85%。
const ThinPoolPressureThreshold = 85

// ThinPoolReading 固定 lvs 探针解析出的实测读数。
type ThinPoolReading struct {
	DataPercent     string
	MetadataPercent string
	// Health 为 lvs(8) lv_attr 第 9 位健康状态：'-' 正常，'D' 数据空间已耗尽（Out of Data space），'M' 元数据只读（Metadata read only）。
	Health   byte
	Pressure bool
}

// HealthNote 返回 thin 池异常健康状态位的说明文案；正常（'-'）返回空串。
func (r ThinPoolReading) HealthNote() string {
	switch r.Health {
	case 'D':
		return "数据空间已耗尽"
	case 'M':
		return "元数据异常（只读）"
	default:
		return ""
	}
}

// ValidThinPool 校验 LVM thin 池的精确 VG/LV 标识（复用 commandgate 单一实现）。
func ValidThinPool(target string) bool {
	return commandgate.ValidThinPool(target)
}

// ThinPoolProbeCommand 构造固定的 LVM thin 池只读探针命令（复用 commandgate 单一实现）。
func ThinPoolProbeCommand(target string) (string, bool) {
	return commandgate.ThinPoolProbeCommand(target)
}

// ParseThinPoolProbe 严格解析固定命令 `lvs --noheadings -o lv_attr,data_percent,metadata_percent -- <VG>/<LV>` 的完整输出：
// 必须恰好一行三列；第一列 10 位属性首字符为 t（thin pool）、第 5 位为 a（活动）；
// 第 9 位健康状态（lvs(8) Volume Health）为 '-' 时按百分比判定，为 'D'（数据空间耗尽）或 'M'（元数据只读）时直接判为压力（百分比仍须合法），
// 其余值（如 'F' 失败、'X' 未知、'p' 缺失）显式报错拒绝，不当成正常；
// 第二、三列分别为 0–100 的十进制百分比，用精确十进制比较判定是否 ≥85%，不先取整。
func ParseThinPoolProbe(out string) (ThinPoolReading, error) {
	bad := errors.New("thin 池探针输出格式、对象类型或百分比无效")
	var lines []string
	for _, line := range strings.Split(out, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) != 1 {
		return ThinPoolReading{}, bad
	}
	fields := strings.Fields(lines[0])
	if len(fields) != 3 {
		return ThinPoolReading{}, bad
	}
	attr := fields[0]
	if len(attr) != 10 {
		return ThinPoolReading{}, bad
	}
	for i := 0; i < len(attr); i++ {
		c := attr[i]
		if c != '-' && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') {
			return ThinPoolReading{}, bad
		}
	}
	if attr[0] != 't' || attr[4] != 'a' {
		return ThinPoolReading{}, bad
	}
	health := attr[8]
	switch health {
	case '-', 'D', 'M':
	default:
		return ThinPoolReading{}, fmt.Errorf("thin 池探针健康状态位异常（lv_attr=%s，第9位=%c），拒绝按正常格式解析", attr, health)
	}
	dataWhole, ok := parseDecimalPercentWhole(fields[1])
	if !ok {
		return ThinPoolReading{}, bad
	}
	metaWhole, ok := parseDecimalPercentWhole(fields[2])
	if !ok {
		return ThinPoolReading{}, bad
	}
	// 阈值为整数 85：对任意非负十进制数 whole.frac，whole.frac >= 85 当且仅当 whole >= 85，避免浮点误差与提前取整。
	// D（数据空间已耗尽）与 M（元数据只读）直接视作压力，不要求百分比达到 85%。
	return ThinPoolReading{
		DataPercent:     fields[1],
		MetadataPercent: fields[2],
		Health:          health,
		Pressure:        health == 'D' || health == 'M' || dataWhole >= ThinPoolPressureThreshold || metaWhole >= ThinPoolPressureThreshold,
	}, nil
}

// parseDecimalPercentWhole 校验 0–100 范围内的非负十进制数（不含百分号与符号位），返回其精确整数部分。
func parseDecimalPercentWhole(s string) (int, bool) {
	intPart, fracPart, hasDot := strings.Cut(s, ".")
	if len(intPart) == 0 || len(intPart) > 3 {
		return 0, false
	}
	if len(intPart) > 1 && intPart[0] == '0' {
		return 0, false
	}
	for i := 0; i < len(intPart); i++ {
		if intPart[i] < '0' || intPart[i] > '9' {
			return 0, false
		}
	}
	if hasDot {
		if len(fracPart) == 0 || len(fracPart) > 6 {
			return 0, false
		}
		for i := 0; i < len(fracPart); i++ {
			if fracPart[i] < '0' || fracPart[i] > '9' {
				return 0, false
			}
		}
	}
	whole, err := strconv.Atoi(intPart)
	if err != nil || whole > 100 {
		return 0, false
	}
	if whole == 100 && hasDot {
		for i := 0; i < len(fracPart); i++ {
			if fracPart[i] != '0' {
				return 0, false
			}
		}
	}
	return whole, true
}
