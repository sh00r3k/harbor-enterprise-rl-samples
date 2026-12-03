package audit

import (
	"slices"
	"sync"
	"time"

	"secretgate/internal/rbac"
)

type DecisionRecord struct {
	Seq         uint64
	Timestamp   time.Time
	PrincipalID string
	RequestID   string
	TargetRef   string
	Action      rbac.ActionMask
	Allowed     bool
	ErrorCode   string
}

type Recorder struct {
	mu      sync.Mutex
	seq     uint64
	maxSize int
	events  []DecisionRecord
}

func NewRecorder(maxSize int) *Recorder {
	if maxSize <= 0 {
		maxSize = 2048
	}
	return &Recorder{
		maxSize: maxSize,
		events:  make([]DecisionRecord, 0, 128),
	}
}

func (r *Recorder) Record(principalID, requestID, targetRef string, action rbac.ActionMask, allowed bool, errCode string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.seq++
	ev := DecisionRecord{
		Seq:         r.seq,
		Timestamp:   time.Now().UTC(),
		PrincipalID: principalID,
		RequestID:   requestID,
		TargetRef:   targetRef,
		Action:      action,
		Allowed:     allowed,
		ErrorCode:   errCode,
	}

	if len(r.events) >= r.maxSize {
		copy(r.events, r.events[1:])
		r.events[len(r.events)-1] = ev
	} else {
		r.events = append(r.events, ev)
	}
}

func (r *Recorder) Snapshot() []DecisionRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.events)
}

func (r *Recorder) CountByErrorCode(code string) int {
	r.mu.Lock()
	defer r.mu.Unlock()

	count := 0
	for _, ev := range r.events {
		if ev.ErrorCode == code {
			count++
		}
	}
	return count
}
