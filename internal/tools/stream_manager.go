package tools

import (
	"context"
	"sync"
)

// StreamManager tracks active streaming connections.
type StreamManager struct {
	streams sync.Map // streamID -> context.CancelFunc
}

// NewStreamManager creates a new stream manager.
func NewStreamManager() *StreamManager {
	return &StreamManager{}
}

// Add registers a new stream with its cancel function.
func (sm *StreamManager) Add(streamID string, cancel context.CancelFunc) {
	sm.streams.Store(streamID, cancel)
}

// Remove removes a stream.
func (sm *StreamManager) Remove(streamID string) {
	sm.streams.LoadAndDelete(streamID)
}

// Cancel cancels a specific stream by ID.
func (sm *StreamManager) Cancel(streamID string) {
	if val, ok := sm.streams.LoadAndDelete(streamID); ok {
		if cancel, ok := val.(context.CancelFunc); ok {
			cancel()
		}
	}
}

// ActiveCount returns the number of active streams.
func (sm *StreamManager) ActiveCount() int {
	count := 0
	sm.streams.Range(func(key, value interface{}) bool {
		count++
		return true
	})
	return count
}

// CancelAll cancels all active streams (for graceful shutdown).
func (sm *StreamManager) CancelAll() {
	sm.streams.Range(func(key, value interface{}) bool {
		if cancel, ok := value.(context.CancelFunc); ok {
			cancel()
		}
		sm.streams.Delete(key)
		return true
	})
}
