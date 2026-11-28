package app

import (
	"os"
	"path/filepath"

	"github.com/kkx600/StarBeacon/internal/config"
	"github.com/kkx600/StarBeacon/internal/packetarchive"
)

func openColdPackets(c config.Config, staging string) (packetarchive.ObjectStorage, error) {
	if c.PacketColdBucket != "" {
		cold, err := packetarchive.NewS3Objects(c.ReplayS3Endpoint, c.ReplayS3AccessKey, c.ReplayS3SecretKey, c.PacketColdBucket, c.ReplayS3Secure)
		if err != nil {
			return nil, err
		}
		cold.StorageClass = c.PacketColdClass
		return cold, nil
	}
	if c.PacketColdDir == "" {
		return nil, nil
	}
	cold, err := packetarchive.NewLocalObjects(c.PacketColdDir)
	if err != nil {
		return nil, err
	}
	coldInfo, err := os.Stat(cold.Dir)
	if err != nil {
		return nil, err
	}
	for _, dir := range []string{filepath.Join(c.PacketDir, "objects"), staging} {
		info, err := os.Stat(dir)
		if err != nil {
			return nil, err
		}
		if os.SameFile(info, coldInfo) {
			return nil, packetarchive.ErrIntegrity
		}
	}
	return cold, nil
}
