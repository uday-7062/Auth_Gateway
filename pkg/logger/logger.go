package logger

import (
	"os"
	"strings"

	"github.com/sirupsen/logrus"
)

// Logger wraps logrus.Logger with our custom configuration
type Logger struct {
	*logrus.Logger
}

// New creates a new logger instance
func New(level, format string) *Logger {
	log := logrus.New()

	// Set log level
	switch strings.ToLower(level) {
	case "debug":
		log.SetLevel(logrus.DebugLevel)
	case "info":
		log.SetLevel(logrus.InfoLevel)
	case "warn", "warning":
		log.SetLevel(logrus.WarnLevel)
	case "error":
		log.SetLevel(logrus.ErrorLevel)
	case "fatal":
		log.SetLevel(logrus.FatalLevel)
	case "panic":
		log.SetLevel(logrus.PanicLevel)
	default:
		log.SetLevel(logrus.InfoLevel)
	}

	// Set log format
	if strings.ToLower(format) == "json" {
		log.SetFormatter(&logrus.JSONFormatter{
			TimestampFormat: "2006-01-02T15:04:05.000Z07:00",
		})
	} else {
		log.SetFormatter(&logrus.TextFormatter{
			FullTimestamp:   true,
			TimestampFormat: "2006-01-02T15:04:05.000Z07:00",
		})
	}

	// Set output to stdout
	log.SetOutput(os.Stdout)

	return &Logger{Logger: log}
}

// WithFields creates a new log entry with the given fields
func (l *Logger) WithFields(fields map[string]interface{}) *logrus.Entry {
	return l.Logger.WithFields(logrus.Fields(fields))
}

// WithField creates a new log entry with a single field
func (l *Logger) WithField(key string, value interface{}) *logrus.Entry {
	return l.Logger.WithField(key, value)
}

// WithError creates a new log entry with an error field
func (l *Logger) WithError(err error) *logrus.Entry {
	return l.Logger.WithError(err)
}

// WithRequestID creates a new log entry with a request ID field
func (l *Logger) WithRequestID(requestID string) *logrus.Entry {
	return l.Logger.WithField("request_id", requestID)
}

// WithService creates a new log entry with a service field
func (l *Logger) WithService(service string) *logrus.Entry {
	return l.Logger.WithField("service", service)
}

// LogRequest logs HTTP request details
func (l *Logger) LogRequest(method, path, userAgent, clientIP string, statusCode int, duration int64) {
	l.WithFields(map[string]interface{}{
		"method":      method,
		"path":        path,
		"user_agent":  userAgent,
		"client_ip":   clientIP,
		"status_code": statusCode,
		"duration_ms": duration,
	}).Info("HTTP request")
}

// LogAuth logs authentication events
func (l *Logger) LogAuth(event, userID, clientIP string, success bool) {
	entry := l.WithFields(map[string]interface{}{
		"event":     event,
		"user_id":   userID,
		"client_ip": clientIP,
		"success":   success,
	})

	if success {
		entry.Info("Authentication event")
	} else {
		entry.Warn("Authentication event")
	}
}

// LogSecurity logs security-related events
func (l *Logger) LogSecurity(event, description, clientIP string, severity string) {
	entry := l.WithFields(map[string]interface{}{
		"event":       event,
		"description": description,
		"client_ip":   clientIP,
		"severity":    severity,
		"category":    "security",
	})

	switch strings.ToLower(severity) {
	case "critical":
		entry.Fatal("Security event")
	case "high":
		entry.Error("Security event")
	case "medium":
		entry.Warn("Security event")
	default:
		entry.Info("Security event")
	}
}
