package users

import (
	"github.com/gin-gonic/gin"
)

func RegisterUserRoutes(router *gin.RouterGroup, handler *UserHandler, tokenService *TokenService) {
	auth := router.Group("/auth")
	{
		// Registration — open
		auth.POST("/register/email", handler.RegisterWithEmail)
		auth.POST("/register/phone", handler.RegisterWithPhone)

		// Email + password login — open
		auth.POST("/login/email", handler.LoginWithEmailPassword)

		// OTP flows — open
		auth.POST("/otp/email/request", handler.RequestEmailOTP)
		auth.POST("/otp/email/verify", handler.VerifyEmailOTP)
		auth.POST("/otp/phone/request", handler.RequestPhoneOTP)
		auth.POST("/otp/phone/verify", handler.VerifyPhoneOTP)

		// Token management — open (token is the credential)
		auth.POST("/refresh", handler.RefreshToken)
		auth.POST("/logout", handler.Logout)
	}

	protected := router.Group("/users")
	protected.Use(AuthMiddleware(tokenService))
	{
		// Current user
		protected.GET("/me", handler.GetMe)
		protected.PUT("/me", handler.UpdateMe)
		protected.DELETE("/me", handler.DeleteMe)
		protected.POST("/me/change-password", handler.ChangePassword)

		// Admin
		//protected.GET("", handler.ListUsers)
		protected.POST("/:id/suspend", handler.SuspendUser)
	}
}