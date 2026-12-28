package store

import (
	"strconv"
	"testing"

	"github.com/kkx600/StarBeacon/internal/qualityevent"
)

func TestCollectionCacheIsTenantScopedAndBounded(t *testing.T) {
	event := func(id string) qualityevent.Event {
		return qualityevent.Event{ID: id, SensorID: "sensor", RegistrationID: "registration"}
	}
	ref := collectionRef{id: "one", sensor: "sensor", registration: "registration"}
	var cache collectionCache
	cache.put("a", []qualityevent.Event{event("one"), event("two")})
	cache.put("a", []qualityevent.Event{event("one")})
	if _, ok := cache.get("a", ref); !ok || cache.size != 2 {
		t.Fatal("重复写入后数量不正确", cache.size)
	}
	if _, ok := cache.get("b", ref); ok {
		t.Fatal("读到了其他租户的事件")
	}
	other := ref
	other.registration = "replaced"
	if _, ok := cache.get("a", other); ok {
		t.Fatal("探针重新注册后仍使用旧事件")
	}
	many := make([]qualityevent.Event, cachedCollectionEvents)
	for i := range many {
		many[i] = event(strconv.Itoa(i))
	}
	cache.put("b", many)
	if _, ok := cache.get("a", ref); ok || cache.size != cachedCollectionEvents {
		t.Fatal("缓存没有上限", cache.size)
	}
	cache.put("a", append(many, event("extra")))
	if cache.size != 0 {
		t.Fatal("超过上限的单次结果不应缓存", cache.size)
	}
}
