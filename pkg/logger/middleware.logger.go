package logger

import (
    "time"

    "github.com/gin-gonic/gin"
    "go.uber.org/zap"
)

func GinLogger() gin.HandlerFunc {
    return func(c *gin.Context) {
        start := time.Now()

        c.Next()

        duration := time.Since(start)

        RequestLogger.Info("incoming request",
            zap.String("type", "request"),
            zap.String("method", c.Request.Method),
            zap.String("path", c.Request.URL.Path),
            zap.Int("status", c.Writer.Status()),
            zap.String("ip", c.ClientIP()),
            zap.Duration("latency", duration),
        )
    }
}