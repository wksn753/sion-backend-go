package users

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// AuthMiddleware validates the JWT and injects user_id into the context
func AuthMiddleware(tokenService *TokenService) gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			fail(c, http.StatusUnauthorized, errors.New("missing authorization header"))
			return
		}

		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
			fail(c, http.StatusUnauthorized, errors.New("authorization header must be: Bearer <token>"))
			return
		}

		claims, err := tokenService.Verify(parts[1])
		if err != nil {
			fail(c, http.StatusUnauthorized, errors.New("invalid or expired token"))
			return
		}

		// Inject user_id for handlers to read via currentUserID()
		c.Set("user_id", claims.UserID)
		c.Next()
	}
}