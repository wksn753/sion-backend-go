package sms

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

type SMSHandler interface {
	Send(ctx *gin.Context)
}

type smsHandler struct {
	service *SMSSender
}

func NewSMSHandler(service *SMSSender) SMSHandler {
	if service == nil {
		panic("SMSSender service cannot be nil")
	}
	return &smsHandler{service: service}
}

func (h *smsHandler) Send(ctx *gin.Context) {
	var req struct {
		Phone   string `json:"phone" binding:"required"`
		Message string `json:"message" binding:"required"`
	}

	if err := ctx.ShouldBindJSON(&req); err != nil {
		ctx.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if err := h.service.Send(ctx, req.Phone, req.Message); err != nil {
		ctx.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	ctx.JSON(http.StatusOK, gin.H{"message": "Message sent successfully"})
}