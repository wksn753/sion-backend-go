package app

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/wksn753/sion-app-backend/internal/users"
	"github.com/wksn753/sion-app-backend/internal/sms"
	"github.com/wksn753/sion-app-backend/pkg/logger"
)

func SetupRouter(deps *Dependencies) *gin.Engine {
	r := gin.New()

	logger.Init()
	r.Use(logger.GinLogger())
	r.Use(logger.ErrorHandler())
	r.Use(gin.Recovery())

	

	api := r.Group("/api")

	api.GET("/ping", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"message": "pong"})
	})

	users.RegisterUserRoutes(api, deps.UserHandler, deps.TokenService)
	
	sms.RegisterSMSRoutes(api, deps.SmsSenderNew)


	return r
}