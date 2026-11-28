package packetarchive

import "time"

const TransferStartTimeout = 90 * time.Second
const MaxTransferTimeout = 11 * time.Minute

// 小段沿用原时限。大段按待传输或校验的较大字节数增加预算。
func TransferTimeout(encoding Encoding) time.Duration {
	const perSecond int64 = 8 << 20
	bytes := max(encoding.RawBytes, encoding.StoredBytes) - (64 << 20)
	if bytes <= 0 {
		return TransferStartTimeout
	}
	return min(MaxTransferTimeout, TransferStartTimeout+time.Duration((bytes+perSecond-1)/perSecond)*time.Second)
}
