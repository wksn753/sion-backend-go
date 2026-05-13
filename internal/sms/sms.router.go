package sms

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func RegisterSMSRoutes(router *gin.RouterGroup, handler SMSHandler) {
	sms := router.Group("/sms")
	{
		sms.GET("/ping", func(c *gin.Context) {
			c.JSON(http.StatusOK, gin.H{"message": "pong"})
		})
		sms.POST("/send", handler.Send)
	}
}