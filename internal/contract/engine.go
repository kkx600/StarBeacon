package contract

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
)

// MinimumEngineVersion 是检测引擎的最低版本，只限制下限，更高的版本一律接受。
// 配置或规则与新版本不兼容时，由装载检查和重放发现。
const MinimumEngineVersion = "8.0.7"

var releaseVersion = regexp.MustCompile(`^(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$`)

// EngineSupported 判断引擎版本是否达到产品的最低要求。
func EngineSupported(version string) bool { return EngineAtLeast(version, MinimumEngineVersion) }

// EngineAtLeast 按三段数字比较版本号，格式无法识别时返回 false。
func EngineAtLeast(version, minimum string) bool {
	parse := func(text string) []int {
		var numbers []int
		for _, part := range releaseVersion.FindStringSubmatch(text) {
			if number, err := strconv.Atoi(part); err == nil {
				numbers = append(numbers, number)
			}
		}
		return numbers
	}
	actual, required := parse(version), parse(minimum)
	return len(actual) == 3 && len(required) == 3 && slices.CompareFunc(actual, required, cmp.Compare[int]) >= 0
}
