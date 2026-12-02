package agent

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"time"

	"github.com/kkx600/StarBeacon/internal/flowmeter"
	bolt "go.etcd.io/bbolt"
)

const flowQueueBytes = 64 * 1024 * 1024

var flowPending = []byte("windows")
var flowMetadata = []byte("metadata")
var flowSize = []byte("bytes")

type flowQueue struct {
	db           *bolt.DB
	registration string
}

func openFlowQueue(path, registration string) (*flowQueue, error) {
	db, err := bolt.Open(filepath.Clean(path), 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	q := &flowQueue{db: db, registration: registration}
	err = db.Update(func(tx *bolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(flowPending); err != nil {
			return err
		}
		meta, err := tx.CreateBucketIfNotExists(flowMetadata)
		if err != nil {
			return err
		}
		if bound := meta.Get([]byte("registration")); bound != nil && string(bound) != registration {
			return flowmeter.ErrWindow
		}
		return meta.Put([]byte("registration"), []byte(registration))
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return q, nil
}

func (q *flowQueue) save(windows []flowmeter.Window) error {
	if len(windows) == 0 {
		return nil
	}
	return q.db.Update(func(tx *bolt.Tx) error {
		pending, meta := tx.Bucket(flowPending), tx.Bucket(flowMetadata)
		used := uintValue(meta.Get(flowSize))
		for _, window := range windows {
			id := append(key(uint64(window.Sequence)), window.Key(q.registration)...)
			value := pending.Get(id)
			if len(value) > 8 && uintValue(value[:8]) >= uint64(window.Revision) {
				continue
			}
			data, err := json.Marshal(window)
			if err != nil || len(data) > flowmeter.MaxPayload {
				return flowmeter.ErrWindow
			}
			used = used - uint64(len(value)) + uint64(8+len(data))
			if used > flowQueueBytes {
				return ErrWALFull
			}
			if err := pending.Put(id, append(key(uint64(window.Revision)), data...)); err != nil {
				return err
			}
		}
		return meta.Put(flowSize, key(used))
	})
}

func (q *flowQueue) next() (id, value []byte, err error) {
	err = q.db.View(func(tx *bolt.Tx) error {
		k, v := tx.Bucket(flowPending).Cursor().First()
		id, value = bytes.Clone(k), bytes.Clone(v)
		return nil
	})
	return
}

func (q *flowQueue) acknowledge(id, uploaded []byte) error {
	return q.db.Update(func(tx *bolt.Tx) error {
		pending, meta := tx.Bucket(flowPending), tx.Bucket(flowMetadata)
		if current := pending.Get(id); !bytes.Equal(current, uploaded) {
			return nil
		}
		if err := pending.Delete(id); err != nil {
			return err
		}
		return meta.Put(flowSize, key(uintValue(meta.Get(flowSize))-uint64(len(uploaded))))
	})
}
