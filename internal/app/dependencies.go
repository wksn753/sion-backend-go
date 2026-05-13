package app

import (
	"context"
	"fmt"
	"os"

	"github.com/wksn753/sion-app-backend/internal/users"
	"github.com/wksn753/sion-app-backend/internal/sms"
	"github.com/wksn753/sion-app-backend/pkg/database"
)

type Dependencies struct {
	UserHandler  *users.UserHandler
	TokenService *users.TokenService
	SmsSenderNew sms.SMSHandler
 }

func Wire(ctx context.Context) (*Dependencies, error) {
	// 1. Database
	db, err := database.NewDatabase(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		return nil, fmt.Errorf("wire: database: %w", err)
	}

	// 2. Infrastructure (repo) — needs DB
	userRepo := users.NewUserInfrastructureImpl(db)

	// 3. Token service — needs repo (to read/write sessions)
	tokenService := users.NewTokenService(os.Getenv("JWT_SECRET"), userRepo)

	// 4. Senders
	mailSender := users.NewMailSender(
		os.Getenv("MAIL_EMAIL"),
		os.Getenv("MAIL_PASSWORD"),
	)
	smsSender := users.NewSMSSender()
	smsSenderNew := sms.NewSMSSender()
	smsSenderNewHandler := sms.NewSMSHandler(smsSenderNew)
	

	// 5. Service — needs repo + senders + tokenService
	userService := users.NewUserService(userRepo, smsSender, mailSender, tokenService)

	// 6. Handler — needs service + tokenService
	userHandler := users.NewUserHandler(userService, tokenService)

	return &Dependencies{
		UserHandler:  userHandler,
		TokenService: tokenService,
		SmsSenderNew: smsSenderNewHandler,
	}, nil
}