package contract

import "testing"

func TestEngineVersionIsAMinimum(t *testing.T) {
	for version, want := range map[string]bool{
		"8.0.7": true, "8.0.9": true, "8.0.10": true, "8.1.0": true, "9.0.0": true, "10.0.0": true,
		"8.0.6": false, "7.0.12": false, "7.10.9": false, "": false, "8.0": false, "8.0.7.1": false, "8.0.9-dev": false, "v8.0.9": false, "8.0.07": false, " 8.0.9": false,
	} {
		if EngineSupported(version) != want {
			t.Error("引擎版本判断错误", version, !want)
		}
	}
	if EngineAtLeast("8.0.9", "8.1.0") || !EngineAtLeast("8.1.0", "8.0.9") || EngineAtLeast("8.0.9", "未知") {
		t.Error("没有按规则包要求比较版本")
	}
}
