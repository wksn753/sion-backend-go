package logger

import (
    "github.com/gin-gonic/gin"
    "go.uber.org/zap"
)

func ErrorHandler() gin.HandlerFunc {
    return func(c *gin.Context) {
        c.Next()

        for _, err := range c.Errors {
            ErrorLogger.Error("request failed",
                zap.String("type", "application"),
                zap.String("path", c.Request.URL.Path),
                zap.String("method", c.Request.Method),
                zap.Error(err.Err),
            )
        }
    }
}