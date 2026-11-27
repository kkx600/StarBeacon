package control

import "testing"

func TestWakeupNotifiesOnlyRequestedTenant(t *testing.T) {
	var wake Wakeup
	first, stopFirst := wake.Watch("tenant_a", "sensor_one")
	defer stopFirst()
	second, stopSecond := wake.Watch("tenant_a", "sensor_two")
	defer stopSecond()
	other, stopOther := wake.Watch("tenant_ab", "sensor_one")
	defer stopOther()

	wake.NotifyTenant("tenant_a")
	wake.NotifyTenant("tenant_a")
	for _, signal := range []<-chan struct{}{first, second} {
		select {
		case <-signal:
		default:
			t.Fatal("同一租户的控制流没有收到唤醒")
		}
	}
	for _, signal := range []<-chan struct{}{first, second, other} {
		select {
		case <-signal:
			t.Fatal("收到多余的信号或其他租户的信号")
		default:
		}
	}
}
