package decision

import (
	"encoding/json"
	"testing"
)

func TestApproversKeepEarlierFormatAndRejectImpossibleLevels(t *testing.T) {
	const mixed = `["user_one",["user_two","user_three"],[]]`
	var levels Approvers
	if err := json.Unmarshal([]byte(mixed), &levels); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(levels)
	if err != nil || string(raw) != mixed {
		t.Fatal("审批级别的格式发生变化", string(raw), err)
	}
	if !levels.Valid(3) || levels.Valid(2) || len(levels.IDs()) != 3 {
		t.Fatal("级数或人员核对有误", levels.IDs())
	}
	for name, invalid := range map[string]Approvers{
		"两级都只有同一个人": {{"user_one"}, {"user_one"}},
		"三级共用两个人":   {{"user_one", "user_two"}, {"user_one", "user_two"}, {"user_two", "user_one"}},
		"同一级重复":     {{"user_one", "user_one"}, {}},
		"标识无效":      {{"User One"}, {}},
	} {
		if invalid.Valid(len(invalid)) {
			t.Fatal("接受了无法完成的审批级别：", name)
		}
	}
	if json.Unmarshal([]byte(`[1]`), &levels) == nil {
		t.Fatal("接受了非字符串的审批人")
	}
}

func TestApproversAllowOnlyTheAssignedPersonAndKeepLaterLevelsPossible(t *testing.T) {
	levels := Approvers{{}, {"user_lead"}}
	for _, tc := range []struct {
		name    string
		decided []string
		actor   string
		allowed bool
	}{
		{"第一级任何人都可以", nil, "user_duty", true},
		{"第二级唯一的审批人不能先占用第一级", nil, "user_lead", false},
		{"第二级由指定的人确认", []string{"user_duty"}, "user_lead", true},
		{"第二级不能由其他人确认", []string{"user_duty"}, "user_other", false},
		{"同一人不能确认两级", []string{"user_lead"}, "user_lead", false},
	} {
		if got := levels.Allows(tc.decided, tc.actor); got != tc.allowed {
			t.Fatal(tc.name, got)
		}
	}
	if !(Approvers{{"user_lead"}, {"user_lead", "user_duty"}}).Allows(nil, "user_lead") || !(Approvers)(nil).Allows([]string{"user_duty"}, "user_lead") {
		t.Fatal("其余级别仍有人时不应拒绝，未指定审批人时任何人都可以确认")
	}
}
