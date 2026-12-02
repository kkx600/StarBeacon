package rulesource

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/kkx600/StarBeacon/internal/outbound"
	"github.com/kkx600/StarBeacon/tests/support/testtuf"
)

type cachedMetadata map[string][]byte

func (cache cachedMetadata) Load(_ context.Context, role string) ([]byte, error) {
	if len(cache[role]) == 0 {
		return nil, fs.ErrNotExist
	}
	return bytes.Clone(cache[role]), nil
}

func (cache cachedMetadata) Persist(_ context.Context, role string, data []byte) error {
	cache[role] = bytes.Clone(data)
	return nil
}

func TestOfflineChannelVerifiesARealRepositoryAndRejectsOlderOrChangedTargets(t *testing.T) {
	root, signer := testtuf.Root(t)
	store := cachedMetadata{}
	channel := Channel{Name: "测试规则", License: "Apache-2.0", Mode: "offline", Target: "stable.rules"}
	proof, rules, err := Verify(t.Context(), channel, root, store, outbound.Policy{}, testtuf.ZIP(t, testtuf.Repository(t, signer, 2)))
	if err != nil || rules != testtuf.Rules || proof.TimestampVersion != 2 || proof.RootVersion != 1 ||
		proof.SHA256 == "" || len(store["timestamp"]) == 0 || len(store["root"]) == 0 {
		t.Fatalf("离线签名制品未核验：%+v %v", proof, err)
	}
	if _, _, err := Verify(t.Context(), channel, root, store, outbound.Policy{}, testtuf.ZIP(t, testtuf.Repository(t, signer, 1))); !errors.Is(err, ErrTrust) {
		t.Fatalf("应拒绝回退，得到 %v", err)
	}
	changed := testtuf.Repository(t, signer, 3)
	changed["targets/stable.rules"] = []byte(strings.Replace(testtuf.Rules, "1000501", "1000502", 1))
	if _, _, err := Verify(t.Context(), channel, root, store, outbound.Policy{}, testtuf.ZIP(t, changed)); !errors.Is(err, ErrTrust) {
		t.Fatalf("应拒绝摘要不同的目标，得到 %v", err)
	}
}

func TestOnlineRuleChannelRejectsRedirectsAndValidatesOrigin(t *testing.T) {
	root, signer := testtuf.Root(t)
	repository := testtuf.Repository(t, signer, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect/timestamp.json" {
			http.Redirect(w, r, "/metadata/timestamp.json", http.StatusFound)
			return
		}
		data := repository[strings.TrimPrefix(r.URL.Path, "/")]
		if data == nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	defer server.Close()
	policy := outbound.Policy{Development: true, PrivateNetworks: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}
	channel := Channel{Name: "测试规则", License: "Apache-2.0", Mode: "online", Target: "stable.rules",
		MetadataURL: server.URL + "/metadata", TargetsURL: server.URL + "/targets", RefreshMinutes: 30}
	if _, rules, err := Verify(t.Context(), channel, root, cachedMetadata{}, policy, nil); err != nil || rules != testtuf.Rules {
		t.Fatalf("在线签名制品未核验：%v", err)
	}
	channel.MetadataURL = server.URL + "/redirect"
	if _, _, err := Verify(t.Context(), channel, root, cachedMetadata{}, policy, nil); !errors.Is(err, ErrTransport) {
		t.Fatalf("应拒绝跳转，得到 %v", err)
	}
	channel.MetadataURL = server.URL + "/metadata?token=unused"
	if _, err := channel.Validate(policy); !errors.Is(err, ErrInput) {
		t.Fatalf("应拒绝带查询参数的源，得到 %v", err)
	}
}
