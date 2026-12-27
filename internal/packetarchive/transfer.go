package packetarchive

import "time"

const TransferStartTimeout = 90 * time.Second
const MaxTransferTimeout = 11 * time.Minute

// 上传不预设链路速度：只要持续有数据到达就继续，中断超过 TransferIdleTimeout 才放弃。
// 按固定速度估算总时限时，低于该速度的链路每次都传不完，只能反复从头重传。
const (
	TransferIdleTimeout = 90 * time.Second
	// VerifyTimeout 是全部字节到达后解码、核验和写入对象存储的时限。
	VerifyTimeout = MaxTransferTimeout
	// TransferConnectionGrace 是连接到期后仍允许在途上传完成的时间。
	TransferConnectionGrace = 45 * time.Minute
	// 租约随传输续期。平台进程异常退出后，最多等待一个租约时长即可重新上传。
	TransferLease        = 3 * time.Minute
	TransferLeaseRenewal = 45 * time.Second
)

// 小段沿用原时限。大段按待传输或校验的较大字节数增加预算。
func TransferTimeout(encoding Encoding) time.Duration {
	const perSecond int64 = 8 << 20
	bytes := max(encoding.RawBytes, encoding.StoredBytes) - (64 << 20)
	if bytes <= 0 {
		return TransferStartTimeout
	}
	return min(MaxTransferTimeout, TransferStartTimeout+time.Duration((bytes+perSecond-1)/perSecond)*time.Second)
}
