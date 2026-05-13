package main

import (
	"context"
	"log"

	"github.com/joho/godotenv"
	"github.com/wksn753/sion-app-backend/internal/app"
)

func main() {
	// Load .env first — before any os.Getenv() calls
	if err := godotenv.Load(); err != nil {
		log.Println("no .env file found, falling back to environment variables")
	}

	ctx := context.Background()

	a, err := app.New(ctx)
	if err != nil {
		log.Fatalf("failed to start app: %v", err)
	}

	if err := a.Run(); err != nil {
		log.Fatalf("server error: %v", err)
	}
}