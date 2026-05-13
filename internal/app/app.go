package app

import (
	"context"
	"fmt"
	"os"

	"github.com/gin-gonic/gin"
)

type App struct {
	router *gin.Engine
}

func New(ctx context.Context) (*App, error) {
	// Wire all dependencies
	deps, err := Wire(ctx)
	if err != nil {
		return nil, fmt.Errorf("app.New: %w", err)
	}

	// Setup router with wired deps
	router := SetupRouter(deps)

	return &App{router: router}, nil
}

func (a *App) Run() error {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	return a.router.Run(":" + port)
}