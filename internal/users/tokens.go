package users

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
	"github.com/google/uuid"
)

var ErrInvalidToken = errors.New("invalid or expired token")

const (
	accessTokenExpiry  = 15 * time.Minute
	refreshTokenExpiry = 30 * 24 * time.Hour // 30 days
)

type Claims struct {
	UserID uuid.UUID `json:"user_id"`
	jwt.RegisteredClaims
}

type TokenPair struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type TokenService struct {
	secret []byte
	repo   UserInfrastructure
}

func NewTokenService(secret string, repo UserInfrastructure) *TokenService {
	return &TokenService{secret: []byte(secret), repo: repo}
}

// Issue creates a JWT access token and a hashed refresh token,
// stores the session, and returns both to the caller
func (t *TokenService) Issue(ctx context.Context, userID uuid.UUID, deviceInfo map[string]interface{}) (*TokenPair, error) {
	// --- Access token ---
	expiresAt := time.Now().Add(accessTokenExpiry)
	claims := Claims{
		UserID: userID,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ID:        uuid.NewString(),
		},
	}
	accessToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(t.secret)
	if err != nil {
		return nil, fmt.Errorf("Issue: sign access token: %w", err)
	}

	// --- Refresh token ---
	rawRefresh, err := generateSecureToken()
	if err != nil {
		return nil, fmt.Errorf("Issue: generate refresh token: %w", err)
	}

	// Hash before storing — same principle as passwords
	hash, err := bcrypt.GenerateFromPassword([]byte(rawRefresh), bcryptCost)
	if err != nil {
		return nil, fmt.Errorf("Issue: hash refresh token: %w", err)
	}

	// Store session
	if err := t.repo.CreateSession(ctx, &Session{
		UserID:     userID,
		TokenHash:  string(hash),
		DeviceInfo: deviceInfo,
		ExpiresAt:  time.Now().Add(refreshTokenExpiry),
	}); err != nil {
		return nil, fmt.Errorf("Issue: create session: %w", err)
	}

	return &TokenPair{
		AccessToken:  accessToken,
		RefreshToken: rawRefresh,
		ExpiresAt:    expiresAt,
	}, nil
}

// Verify validates a JWT access token and returns the claims
func (t *TokenService) Verify(tokenStr string) (*Claims, error) {
	token, err := jwt.ParseWithClaims(tokenStr, &Claims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return t.secret, nil
	})
	if err != nil || !token.Valid {
		return nil, ErrInvalidToken
	}
	claims, ok := token.Claims.(*Claims)
	if !ok {
		return nil, ErrInvalidToken
	}
	return claims, nil
}

// Refresh validates a refresh token, revokes the old session,
// and issues a brand new token pair
func (t *TokenService) Refresh(ctx context.Context, rawRefreshToken string, deviceInfo map[string]interface{}) (*TokenPair, error) {
	// Find all active sessions and verify against stored hashes
	session, err := t.repo.GetSessionByToken(ctx, rawRefreshToken)
	if errors.Is(err, ErrNotFound) {
		return nil, ErrInvalidToken
	}
	if err != nil {
		return nil, fmt.Errorf("Refresh: get session: %w", err)
	}

	if time.Now().After(session.ExpiresAt) {
		_ = t.repo.DeleteSession(ctx, session.ID)
		return nil, ErrInvalidToken
	}

	// Revoke old session (rotation — old token can never be reused)
	if err := t.repo.DeleteSession(ctx, session.ID); err != nil {
		return nil, fmt.Errorf("Refresh: revoke session: %w", err)
	}

	// Issue fresh pair
	return t.Issue(ctx, session.UserID, deviceInfo)
}

// Revoke deletes a specific session (logout)
func (t *TokenService) Revoke(ctx context.Context, rawRefreshToken string) error {
	session, err := t.repo.GetSessionByToken(ctx, rawRefreshToken)
	if errors.Is(err, ErrNotFound) {
		return nil // already gone — that's fine
	}
	if err != nil {
		return fmt.Errorf("Revoke: %w", err)
	}
	return t.repo.DeleteSession(ctx, session.ID)
}

func generateSecureToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}