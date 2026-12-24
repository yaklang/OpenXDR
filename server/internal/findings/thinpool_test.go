package findings

import (
	"strings"
	"testing"
)

func TestParseThinPoolProbe(t *testing.T) {
	for _, tc := range []struct {
		name     string
		out      string
		data     string
		meta     string
		health   byte
		note     string
		pressure bool
		bad      bool
		errSub   string
	}{
		{"real_data_pressure", "  twi-aotz-- 85.75 6.90\n", "85.75", "6.90", '-', "", true, false, ""},
		{"exact_data_85", "twi-aotz-- 85 0\n", "85", "0", '-', "", true, false, ""},
		{"exact_data_85_00", "  twi-aotz-- 85.00 12.34\n", "85.00", "12.34", '-', "", true, false, ""},
		{"exact_meta_85_00", "  twi-aotz-- 12.34 85.00\n", "12.34", "85.00", '-', "", true, false, ""},
		{"below_threshold_84_99", "  twi-aotz-- 84.99 84.99\n", "84.99", "84.99", '-', "", false, false, ""},
		{"below_threshold_84_9999", "  twi-aotz-- 84.9999 0.00\n", "84.9999", "0.00", '-', "", false, false, ""},
		{"zero_both", "  twi-aotz-- 0.00 0.00\n", "0.00", "0.00", '-', "", false, false, ""},
		{"hundred_both", "  twi-aotz-- 100.00 100\n", "100.00", "100", '-', "", true, false, ""},
		// 第 9 位 D（数据空间耗尽）与 M（元数据只读）不看百分比直接算压力
		{"health_out_of_data", "  twi-aotzD- 80.00 10.00\n", "80.00", "10.00", 'D', "数据空间已耗尽", true, false, ""},
		{"health_metadata_ro", "  twi-aotzM- 50.00 80.00\n", "50.00", "80.00", 'M', "元数据异常（只读）", true, false, ""},
		{"health_D_bad_percent_rejected", "  twi-aotzD- bad 10.00\n", "", "", 0, "", false, true, ""},
		{"health_M_missing_percent_rejected", "  twi-aotzM- 50.00\n", "", "", 0, "", false, true, ""},
		// 普通 thin 卷与非 thin pool
		{"thin_volume_real", "  Vwi-aotz-- 95.92        \n", "", "", 0, "", false, true, ""},
		{"thin_volume_3cols", "  Vwi-aotz-- 95.92 10.00\n", "", "", 0, "", false, true, ""},
		{"linear_lv", "  -wi-ao---- 85.00 10.00\n", "", "", 0, "", false, true, ""},
		// 非活动状态（第 5 位不是 a）
		{"inactive_pool", "  twi---tz-- 85.75 6.90\n", "", "", 0, "", false, true, ""},
		{"suspended_pool", "  twi-sotz-- 85.75 6.90\n", "", "", 0, "", false, true, ""},
		{"readonly_unknown_state", "  twi-XXtz--              \n", "", "", 0, "", false, true, ""},
		// 第 9 位 F、p、X 等其他健康异常仍显式报错拒绝，不当成正常
		{"health_failed", "  twi-aotzF- 10.00 10.00\n", "", "", 0, "", false, true, "健康状态位异常"},
		{"health_partial", "  twi-aotzp- 10.00 10.00\n", "", "", 0, "", false, true, "健康状态位异常"},
		{"health_unknown", "  twi-aotzX- 10.00 10.00\n", "", "", 0, "", false, true, "健康状态位异常"},
		// 属性长度、行数、列数异常
		{"short_attr", "  twi-aotz- 85.00 6.90\n", "", "", 0, "", false, true, ""},
		{"long_attr", "  twi-aotz--- 85.00 6.90\n", "", "", 0, "", false, true, ""},
		{"empty", "   \n", "", "", 0, "", false, true, ""},
		{"two_lines", "  twi-aotz-- 85.75 6.90\n  twi-aotz-- 10.00 2.00\n", "", "", 0, "", false, true, ""},
		{"with_header", "  Attr Data% Meta%\n  twi-aotz-- 85.75 6.90\n", "", "", 0, "", false, true, ""},
		{"extra_col", "  twi-aotz-- 85.75 6.90 extra\n", "", "", 0, "", false, true, ""},
		{"missing_meta", "  twi-aotz-- 85.75\n", "", "", 0, "", false, true, ""},
		// 百分比越界或格式非法
		{"over_100_frac", "  twi-aotz-- 100.01 6.90\n", "", "", 0, "", false, true, ""},
		{"over_100_int", "  twi-aotz-- 101 6.90\n", "", "", 0, "", false, true, ""},
		{"meta_over_100", "  twi-aotz-- 10.00 100.1\n", "", "", 0, "", false, true, ""},
		{"negative", "  twi-aotz-- -1.00 6.90\n", "", "", 0, "", false, true, ""},
		{"percent_sign", "  twi-aotz-- 85.75% 6.90%\n", "", "", 0, "", false, true, ""},
		{"trailing_dot", "  twi-aotz-- 85. 6.90\n", "", "", 0, "", false, true, ""},
		{"leading_dot", "  twi-aotz-- .50 6.90\n", "", "", 0, "", false, true, ""},
		{"leading_zero", "  twi-aotz-- 085.00 6.90\n", "", "", 0, "", false, true, ""},
		{"comma_decimal", "  twi-aotz-- 85,75 6.90\n", "", "", 0, "", false, true, ""},
		{"scientific", "  twi-aotz-- 8.5e1 6.90\n", "", "", 0, "", false, true, ""},
		{"double_dot", "  twi-aotz-- 85.1.2 6.90\n", "", "", 0, "", false, true, ""},
		{"nan", "  twi-aotz-- NaN 6.90\n", "", "", 0, "", false, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseThinPoolProbe(tc.out)
			if (err != nil) != tc.bad {
				t.Fatalf("got=%+v err=%v bad=%t", got, err, tc.bad)
			}
			if tc.bad {
				if tc.errSub != "" && !strings.Contains(err.Error(), tc.errSub) {
					t.Fatalf("报错缺少预期说明 %q: %v", tc.errSub, err)
				}
				return
			}
			if got.DataPercent != tc.data || got.MetadataPercent != tc.meta || got.Health != tc.health || got.HealthNote() != tc.note || got.Pressure != tc.pressure {
				t.Fatalf("got=%+v note=%q want data=%s meta=%s health=%c note=%q pressure=%t", got, got.HealthNote(), tc.data, tc.meta, tc.health, tc.note, tc.pressure)
			}
		})
	}
}
