package logger

import (
    "go.uber.org/zap"
    "go.uber.org/zap/zapcore"
)

var (
    RequestLogger *zap.Logger
    ErrorLogger   *zap.Logger
)

func Init() error {
    requestConfig := zap.NewProductionConfig()
    requestConfig.Level = zap.NewAtomicLevelAt(zap.InfoLevel)
    requestConfig.Encoding = "json"

    errorConfig := zap.NewProductionConfig()
    errorConfig.Level = zap.NewAtomicLevelAt(zap.ErrorLevel)
    errorConfig.Encoding = "console"

    var err error

    RequestLogger, err = requestConfig.Build()
    if err != nil {
        return err
    }

    ErrorLogger, err = errorConfig.Build(
        zap.AddStacktrace(zapcore.ErrorLevel),
    )

    return err
}