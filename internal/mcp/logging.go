package mcp

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// rotatingWriter is an io.Writer that handles log file rotation by date and size.
type rotatingWriter struct {
	basePath    string // original configured path, e.g. "./logs/mcp-server.log"
	maxSize     int64  // max bytes per file before size rotation
	dailyRotate bool   // whether to create a new file each day

	mu          sync.Mutex
	file        *os.File
	currentDate string // "2006-01-02" of the currently open file
	currentSize int64
}

// buildDailyPath returns the daily-rotated path for the given date.
// e.g. "./logs/mcp-server.log" -> "./logs/mcp-server-2026-05-21.log"
func (w *rotatingWriter) buildDailyPath(t time.Time) string {
	dir := filepath.Dir(w.basePath)
	ext := filepath.Ext(w.basePath)
	base := strings.TrimSuffix(filepath.Base(w.basePath), ext)
	dateStr := t.Format("2006-01-02")
	return filepath.Join(dir, fmt.Sprintf("%s-%s%s", base, dateStr, ext))
}

// openFile opens or creates the log file for writing, creating parent dirs if needed.
func (w *rotatingWriter) openFile(path string) (*os.File, error) {
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return nil, err
		}
	}
	return os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
}

// rotateBySize renames the current file with a .1 suffix and shifts existing backups.
func (w *rotatingWriter) rotateBySize() error {
	if w.file == nil {
		return nil
	}

	// Close current file
	if err := w.file.Close(); err != nil {
		return err
	}

	// Rename chain: current -> .1, .1 -> .2, .2 -> .3, ...
	// Only keep up to 3 backup files per day
	currentPath := w.file.Name()
	for i := 3; i >= 1; i-- {
		var oldPath, newPath string
		if i == 1 {
			oldPath = currentPath
			newPath = currentPath + ".1"
		} else {
			oldPath = fmt.Sprintf("%s.%d", currentPath, i-1)
			newPath = fmt.Sprintf("%s.%d", currentPath, i)
		}
		// Try to rename oldPath to newPath
		if _, err := os.Stat(oldPath); err == nil {
			os.Rename(oldPath, newPath)
		}
	}

	// Open a new file at the same path
	newFile, err := w.openFile(currentPath)
	if err != nil {
		return err
	}
	w.file = newFile
	w.currentSize = 0
	return nil
}

// Write implements io.Writer. It handles daily and size-based rotation.
func (w *rotatingWriter) Write(p []byte) (n int, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	today := time.Now().Format("2006-01-02")

	// Daily rotation: close current file if date changed, open new one
	if w.dailyRotate && w.currentDate != today {
		if w.file != nil {
			w.file.Close()
		}
		w.currentDate = today
		dailyPath := w.buildDailyPath(time.Now())
		newFile, err := w.openFile(dailyPath)
		if err != nil {
			return 0, err
		}
		w.file = newFile
		// Get current size of the new file (may exist from earlier today)
		fi, _ := newFile.Stat()
		w.currentSize = fi.Size()
	}

	// Size rotation: if adding this write would exceed max, rotate first
	if w.maxSize > 0 && w.currentSize+int64(len(p)) > w.maxSize && w.file != nil {
		if err := w.rotateBySize(); err != nil {
			// If rotation fails, try to continue anyway
			w.file.Close()
			w.file = nil
		}
	}

	// If no file is open (first write or error recovery), open one
	if w.file == nil {
		var path string
		if w.dailyRotate {
			w.currentDate = today
			path = w.buildDailyPath(time.Now())
		} else {
			path = w.basePath
		}
		newFile, err := w.openFile(path)
		if err != nil {
			return 0, err
		}
		w.file = newFile
		fi, _ := newFile.Stat()
		w.currentSize = fi.Size()
	}

	n, err = w.file.Write(p)
	w.currentSize += int64(n)
	return n, err
}

// Close closes the underlying file.
func (w *rotatingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file != nil {
		return w.file.Close()
	}
	return nil
}

// InitLogging initializes the structured logger based on configuration.
func InitLogging(level, format, output string, console bool, maxSizeMB int, dailyRotate bool) *slog.Logger {
	var logLevel slog.Level
	switch strings.ToLower(level) {
	case "debug":
		logLevel = slog.LevelDebug
	case "warn":
		logLevel = slog.LevelWarn
	case "error":
		logLevel = slog.LevelError
	default:
		logLevel = slog.LevelInfo
	}

	opts := &slog.HandlerOptions{
		Level: logLevel,
	}

	// Build the writer(s)
	var writers []io.Writer

	// Console output
	if console {
		writers = append(writers, os.Stdout)
	}

	// File output
	if strings.HasPrefix(output, "file:") {
		path := strings.TrimPrefix(output, "file:")

		rw := &rotatingWriter{
			basePath:    path,
			maxSize:     int64(maxSizeMB) * 1024 * 1024,
			dailyRotate: dailyRotate,
		}
		writers = append(writers, rw)
	} else {
		// Non-file output (stdout/stderr) — only if console not already added
		switch strings.ToLower(output) {
		case "stdout":
			if !console {
				writers = append(writers, os.Stdout)
			}
		case "stderr":
			writers = append(writers, os.Stderr)
		default:
			writers = append(writers, os.Stderr)
		}
	}

	var writer io.Writer
	if len(writers) == 1 {
		writer = writers[0]
	} else {
		writer = io.MultiWriter(writers...)
	}

	var handler slog.Handler
	if strings.ToLower(format) == "text" {
		handler = slog.NewTextHandler(writer, opts)
	} else {
		handler = slog.NewJSONHandler(writer, opts)
	}

	logger := slog.New(handler)
	slog.SetDefault(logger)
	return logger
}