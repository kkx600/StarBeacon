# IP 归属地离线库

`ip2region_v4.xdb` 取自 [ip2region](https://github.com/lionsoul2014/ip2region) v3.19.0，按 Apache-2.0 或 MIT 许可分发，许可原文见同目录 `LICENSE.md`。

| 项目 | 值 |
| --- | --- |
| 文件大小 | 11,122,742 字节 |
| SHA-256 | `a12ad5aca1277d67e525efcda531a20cc0d654ff4f087150d45bc17fca4bc260` |
| 覆盖范围 | IPv4，国家、省份、城市和运营商 |

平台只在本机查询，不向外部服务发送地址。更新时替换安装目录下的 `share/geoip/ip2region_v4.xdb`，或用 `SB_GEOIP_DATABASE` 指定其他位置，重启平台后生效。IPv6 地址暂不查询归属地。
