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
		pressure bool
		bad      bool
		errSub   string
	}{
		{"real_data_pressure", "  twi-aotz-- 85.75 6.90\n", "85.75", "6.90", true, false, ""},
		{"exact_data_85", "twi-aotz-- 85 0\n", "85", "0", true, false, ""},
		{"exact_data_85_00", "  twi-aotz-- 85.00 12.34\n", "85.00", "12.34", true, false, ""},
		{"exact_meta_85_00", "  twi-aotz-- 12.34 85.00\n", "12.34", "85.00", true, false, ""},
		{"below_threshold_84_99", "  twi-aotz-- 84.99 84.99\n", "84.99", "84.99", false, false, ""},
		{"below_threshold_84_9999", "  twi-aotz-- 84.9999 0.00\n", "84.9999", "0.00", false, false, ""},
		{"zero_both", "  twi-aotz-- 0.00 0.00\n", "0.00", "0.00", false, false, ""},
		{"hundred_both", "  twi-aotz-- 100.00 100\n", "100.00", "100", true, false, ""},
		// 普通 thin 卷与非 thin pool
		{"thin_volume_real", "  Vwi-aotz-- 95.92        \n", "", "", false, true, ""},
		{"thin_volume_3cols", "  Vwi-aotz-- 95.92 10.00\n", "", "", false, true, ""},
		{"linear_lv", "  -wi-ao---- 85.00 10.00\n", "", "", false, true, ""},
		// 非活动状态（第 5 位不是 a）
		{"inactive_pool", "  twi---tz-- 85.75 6.90\n", "", "", false, true, ""},
		{"suspended_pool", "  twi-sotz-- 85.75 6.90\n", "", "", false, true, ""},
		{"readonly_unknown_state", "  twi-XXtz--              \n", "", "", false, true, ""},
		// 第 9 位健康状态异常必须显式报错拒绝，不当成正常
		{"health_out_of_data", "  twi-aotzD- 80.00 10.00\n", "", "", false, true, "健康状态位异常"},
		{"health_metadata_ro", "  twi-aotzM- 50.00 80.00\n", "", "", false, true, "健康状态位异常"},
		{"health_failed", "  twi-aotzF- 10.00 10.00\n", "", "", false, true, "健康状态位异常"},
		{"health_partial", "  twi-aotzp- 10.00 10.00\n", "", "", false, true, "健康状态位异常"},
		{"health_unknown", "  twi-aotzX- 10.00 10.00\n", "", "", false, true, "健康状态位异常"},
		// 属性长度、行数、列数异常
		{"short_attr", "  twi-aotz- 85.00 6.90\n", "", "", false, true, ""},
		{"long_attr", "  twi-aotz--- 85.00 6.90\n", "", "", false, true, ""},
		{"empty", "   \n", "", "", false, true, ""},
		{"two_lines", "  twi-aotz-- 85.75 6.90\n  twi-aotz-- 10.00 2.00\n", "", "", false, true, ""},
		{"with_header", "  Attr Data% Meta%\n  twi-aotz-- 85.75 6.90\n", "", "", false, true, ""},
		{"extra_col", "  twi-aotz-- 85.75 6.90 extra\n", "", "", false, true, ""},
		{"missing_meta", "  twi-aotz-- 85.75\n", "", "", false, true, ""},
		// 百分比越界或格式非法
		{"over_100_frac", "  twi-aotz-- 100.01 6.90\n", "", "", false, true, ""},
		{"over_100_int", "  twi-aotz-- 101 6.90\n", "", "", false, true, ""},
		{"meta_over_100", "  twi-aotz-- 10.00 100.1\n", "", "", false, true, ""},
		{"negative", "  twi-aotz-- -1.00 6.90\n", "", "", false, true, ""},
		{"percent_sign", "  twi-aotz-- 85.75% 6.90%\n", "", "", false, true, ""},
		{"trailing_dot", "  twi-aotz-- 85. 6.90\n", "", "", false, true, ""},
		{"leading_dot", "  twi-aotz-- .50 6.90\n", "", "", false, true, ""},
		{"leading_zero", "  twi-aotz-- 085.00 6.90\n", "", "", false, true, ""},
		{"comma_decimal", "  twi-aotz-- 85,75 6.90\n", "", "", false, true, ""},
		{"scientific", "  twi-aotz-- 8.5e1 6.90\n", "", "", false, true, ""},
		{"double_dot", "  twi-aotz-- 85.1.2 6.90\n", "", "", false, true, ""},
		{"nan", "  twi-aotz-- NaN 6.90\n", "", "", false, true, ""},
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
			if got.DataPercent != tc.data || got.MetadataPercent != tc.meta || got.Pressure != tc.pressure {
				t.Fatalf("got=%+v want data=%s meta=%s pressure=%t", got, tc.data, tc.meta, tc.pressure)
			}
		})
	}
}
