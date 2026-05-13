package users

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type UserHandler struct {
	service      UserService
	tokenService *TokenService
}

func NewUserHandler(service UserService, tokenService *TokenService) *UserHandler {
	return &UserHandler{service: service, tokenService: tokenService}
}

// ============================================================
// REQUEST / RESPONSE TYPES
// ============================================================

type registerEmailRequest struct {
	FullName string `json:"full_name" binding:"required,min=2,max=255"`
	Email    string `json:"email"     binding:"required,email"`
	Password string `json:"password"  binding:"required,min=8"`
}

type registerPhoneRequest struct {
	FullName string `json:"full_name" binding:"required,min=2,max=255"`
	Phone    string `json:"phone"     binding:"required"`
}

type loginEmailPasswordRequest struct {
	Email    string `json:"email"    binding:"required,email"`
	Password string `json:"password" binding:"required"`
}

type requestOTPRequest struct {
	Value string `json:"value" binding:"required"` // email or phone
}

type verifyOTPRequest struct {
	Value string `json:"value" binding:"required"`
	Code  string `json:"code"  binding:"required,len=6"`
}

type refreshTokenRequest struct {
	RefreshToken string `json:"refresh_token" binding:"required"`
}

type logoutRequest struct {
	RefreshToken string `json:"refresh_token" binding:"required"`
}

type updateUserRequest struct {
	FullName string `json:"full_name" binding:"required,min=2,max=255"`
}

type changePasswordRequest struct {
	OldPassword string `json:"old_password" binding:"required"`
	NewPassword string `json:"new_password" binding:"required,min=8"`
}

// ============================================================
// HELPERS
// ============================================================

func ok(c *gin.Context, data any) {
	c.JSON(http.StatusOK, gin.H{"data": data})
}

func created(c *gin.Context, data any) {
	c.JSON(http.StatusCreated, gin.H{"data": data})
}

func fail(c *gin.Context, status int, err error) {
	c.AbortWithStatusJSON(status, gin.H{"error": err.Error()})
}

func deviceInfo(c *gin.Context) map[string]interface{} {
	return map[string]interface{}{
		"ip":         c.ClientIP(),
		"user_agent": c.Request.UserAgent(),
	}
}

// currentUserID extracts the user ID set by AuthMiddleware
func currentUserID(c *gin.Context) (uuid.UUID, bool) {
	val, exists := c.Get("user_id")
	if !exists {
		return uuid.Nil, false
	}
	id, ok := val.(uuid.UUID)
	return id, ok
}

// mapServiceError converts service errors to HTTP status codes
func mapServiceError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrIdentityExists):
		fail(c, http.StatusConflict, err)
	case errors.Is(err, ErrIdentityNotFound):
		fail(c, http.StatusNotFound, err)
	case errors.Is(err, ErrInvalidCredentials):
		fail(c, http.StatusUnauthorized, err)
	case errors.Is(err, ErrLocked):
		fail(c, http.StatusTooManyRequests, err)
	case errors.Is(err, ErrAccountSuspended):
		fail(c, http.StatusForbidden, err)
	case errors.Is(err, ErrAccountDeleted):
		fail(c, http.StatusNotFound, err)
	case errors.Is(err, ErrOTPExpired):
		fail(c, http.StatusUnprocessableEntity, err)
	case errors.Is(err, ErrOTPUsed):
		fail(c, http.StatusUnprocessableEntity, err)
	case errors.Is(err, ErrNotFound):
		fail(c, http.StatusNotFound, err)
	case errors.Is(err, ErrInvalidToken):
		fail(c, http.StatusUnauthorized, err)
	default:
		fail(c, http.StatusInternalServerError, errors.New("internal server error"))
	}
}

// ============================================================
// AUTH HANDLERS — open
// ============================================================

// POST /auth/register/email
func (h *UserHandler) RegisterWithEmail(c *gin.Context) {
	var req registerEmailRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, err)
		return
	}

	user, err := h.service.RegisterWithEmail(c.Request.Context(), req.FullName, req.Email, req.Password)
	if err != nil {
		mapServiceError(c, err)
		return
	}

	created(c, user)
}

// POST /auth/register/phone
func (h *UserHandler) RegisterWithPhone(c *gin.Context) {
	var req registerPhoneRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, err)
		return
	}

	user, err := h.service.RegisterWithPhone(c.Request.Context(), req.FullName, req.Phone)
	if err != nil {
		mapServiceError(c, err)
		return
	}

	created(c, user)
}

// POST /auth/login/email
func (h *UserHandler) LoginWithEmailPassword(c *gin.Context) {
	var req loginEmailPasswordRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, err)
		return
	}

	tokens, err := h.service.LoginWithEmailPassword(
		c.Request.Context(), req.Email, req.Password, deviceInfo(c),
	)
	if err != nil {
		mapServiceError(c, err)
		return
	}

	ok(c, tokens)
}

// POST /auth/otp/email/request
func (h *UserHandler) RequestEmailOTP(c *gin.Context) {
	var req requestOTPRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, err)
		return
	}

	if err := h.service.RequestEmailOTP(c.Request.Context(), req.Value); err != nil {
		mapServiceError(c, err)
		return
	}

	ok(c, gin.H{"message": "OTP sent to " + req.Value})
}

// POST /auth/otp/email/verify
func (h *UserHandler) VerifyEmailOTP(c *gin.Context) {
	var req verifyOTPRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, err)
		return
	}

	tokens, err := h.service.VerifyEmailOTP(
		c.Request.Context(), req.Value, req.Code, deviceInfo(c),
	)
	if err != nil {
		mapServiceError(c, err)
		return
	}

	ok(c, tokens)
}

// POST /auth/otp/phone/request
func (h *UserHandler) RequestPhoneOTP(c *gin.Context) {
	var req requestOTPRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, err)
		return
	}

	if err := h.service.RequestPhoneOTP(c.Request.Context(), req.Value); err != nil {
		mapServiceError(c, err)
		return
	}

	ok(c, gin.H{"message": "OTP sent to " + req.Value})
}

// POST /auth/otp/phone/verify
func (h *UserHandler) VerifyPhoneOTP(c *gin.Context) {
	var req verifyOTPRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, err)
		return
	}

	tokens, err := h.service.VerifyPhoneOTP(
		c.Request.Context(), req.Value, req.Code, deviceInfo(c),
	)
	if err != nil {
		mapServiceError(c, err)
		return
	}

	ok(c, tokens)
}

// POST /auth/refresh
func (h *UserHandler) RefreshToken(c *gin.Context) {
	var req refreshTokenRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, err)
		return
	}

	tokens, err := h.service.RefreshToken(c.Request.Context(), req.RefreshToken, deviceInfo(c))
	if err != nil {
		mapServiceError(c, err)
		return
	}

	ok(c, tokens)
}

// POST /auth/logout
func (h *UserHandler) Logout(c *gin.Context) {
	var req logoutRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, err)
		return
	}

	if err := h.service.Logout(c.Request.Context(), req.RefreshToken); err != nil {
		mapServiceError(c, err)
		return
	}

	ok(c, gin.H{"message": "logged out"})
}

// ============================================================
// USER HANDLERS — protected
// ============================================================

// GET /users/me
func (h *UserHandler) GetMe(c *gin.Context) {
	userID, ok2 := currentUserID(c)
	if !ok2 {
		fail(c, http.StatusUnauthorized, errors.New("unauthorized"))
		return
	}

	user, err := h.service.GetUser(c.Request.Context(), userID)
	if err != nil {
		mapServiceError(c, err)
		return
	}

	ok(c, user)
}

// PUT /users/me
func (h *UserHandler) UpdateMe(c *gin.Context) {
	userID, ok2 := currentUserID(c)
	if !ok2 {
		fail(c, http.StatusUnauthorized, errors.New("unauthorized"))
		return
	}

	var req updateUserRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, err)
		return
	}

	user, err := h.service.UpdateUser(c.Request.Context(), userID, req.FullName)
	if err != nil {
		mapServiceError(c, err)
		return
	}

	ok(c, user)
}

// DELETE /users/me
func (h *UserHandler) DeleteMe(c *gin.Context) {
	userID, ok2 := currentUserID(c)
	if !ok2 {
		fail(c, http.StatusUnauthorized, errors.New("unauthorized"))
		return
	}

	if err := h.service.DeleteUser(c.Request.Context(), userID); err != nil {
		mapServiceError(c, err)
		return
	}

	c.Status(http.StatusNoContent)
}

// POST /users/me/change-password
func (h *UserHandler) ChangePassword(c *gin.Context) {
	userID, ok2 := currentUserID(c)
	if !ok2 {
		fail(c, http.StatusUnauthorized, errors.New("unauthorized"))
		return
	}

	var req changePasswordRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, err)
		return
	}

	if err := h.service.ChangePassword(c.Request.Context(), userID, req.OldPassword, req.NewPassword); err != nil {
		mapServiceError(c, err)
		return
	}

	ok(c, gin.H{"message": "password updated"})
}

// ============================================================
// ADMIN HANDLERS — protected
// ============================================================

// // GET /users
// func (h *UserHandler) ListUsers(c *gin.Context) {
// 	users, err := h.service.GetAllUsers(c.Request.Context())
// 	if err != nil {
// 		mapServiceError(c, err)
// 		return
// 	}

// 	ok(c, users)
// }

// POST /users/:id/suspend
func (h *UserHandler) SuspendUser(c *gin.Context) {
	idStr := c.Param("id")
	userID, err := uuid.Parse(idStr)
	if err != nil {
		fail(c, http.StatusBadRequest, errors.New("invalid user id"))
		return
	}

	if err := h.service.SuspendUser(c.Request.Context(), userID); err != nil {
		mapServiceError(c, err)
		return
	}

	ok(c, gin.H{"message": "user suspended"})
}