package intelligence

import "testing"

func TestRiskArchiveAttributesOriginalProducerAndRejectsConflicts(t *testing.T) {
	one := "11111111-1111-1111-1111-111111111111"
	two := "22222222-2222-2222-2222-222222222222"
	attr := `{"uuid":"` + one + `","timestamp":"1771000000","to_ids":true,"type":"ip-src","value":"192.0.2.1"}`
	a := []byte(`{"Event":{"Orgc":{"uuid":"` + two + `"},"Attribute":[` + attr + `]}}`)
	m, err := ArchiveOrigins(MISP, [][]byte{a, a})
	if err != nil || len(m) != 1 {
		t.Fatal(m, err)
	}
	for _, item := range m {
		if item.Organization != two || len(item.Digest) != 64 {
			t.Fatal(item)
		}
	}
	if _, err := ArchiveOrigins(MISP, [][]byte{a, []byte(attr)}); err == nil {
		t.Fatal("来源冲突未被识别")
	}
	stix := []byte(`{"objects":[{"type":"indicator","spec_version":"2.1","id":"indicator--` + one + `","created_by_ref":"identity--` + two + `","modified":"2026-04-10T00:00:00Z","valid_from":"2026-04-09T00:00:00Z","pattern_type":"stix","pattern":"[ipv4-addr:value = '192.0.2.1']"}]}`)
	m, err = ArchiveOrigins(STIX, [][]byte{stix})
	if err != nil || len(m) != 1 {
		t.Fatal(m, err)
	}
	for _, item := range m {
		if item.Organization != two {
			t.Fatal(item)
		}
	}
}
