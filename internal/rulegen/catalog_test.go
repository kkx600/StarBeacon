package rulegen

import "testing"

func TestCatalogReadsDisplayFields(t *testing.T) {
	text := "# 说明\r\n" + `alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:"SSH \"scan\"\; burst"; flow:to_server; classtype:attempted-recon; sid:2001219; rev:20; metadata:created_at 2010_07_30, signature_severity Major, updated_at 2024_03_08;)` + "\n" +
		`#alert http any any -> any any (msg:"停用"; sid:2; rev:1;)` + "\n" + `alert dns any any -> any any (msg:"无元数据"; sid:3; rev:1;)`
	got, err := Catalog(text)
	if err != nil || len(got) != 2 {
		t.Fatal("规则目录数量不正确", got, err)
	}
	first := got[0]
	if first.SID != 2001219 || first.Revision != 20 || first.Protocol != "tcp" || first.Message != `SSH "scan"; burst` || first.ClassType != "attempted-recon" || first.Severity != "Major" || first.UpdatedAt != "2024-03-08" {
		t.Fatal("规则字段解析错误", first)
	}
	if got[1].SID != 3 || got[1].Severity != "" {
		t.Fatal("缺失的元数据被补造", got[1])
	}
	if _, err := Catalog(`alert tcp any any -> any any (msg:"缺少编号";)`); err == nil {
		t.Fatal("缺少编号的规则被接受")
	}
}
