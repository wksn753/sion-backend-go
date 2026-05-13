package users

import (
    "context"
    "errors"
    "fmt"
    "time"

    "github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
	"github.com/georgysavva/scany/v2/pgxscan"
    "github.com/wksn753/sion-app-backend/pkg/database"
)


type UserInfrastructure interface {
    CreateUser(ctx context.Context, user *User) (*User, error)
    GetUserByID(ctx context.Context, id uuid.UUID) (*User, error)
    UpdateUser(ctx context.Context, user *User) error
    DeleteUser(ctx context.Context, id uuid.UUID) error
    GetAllUsers(ctx context.Context) ([]User, error)

    GetUserByEmail(ctx context.Context, email string) (*User, error)
    GetUserByPhoneNumber(ctx context.Context, phoneNumber string) (*User, error)

    CreateIdentity(ctx context.Context, userID uuid.UUID, identityType IdentityType, value string) (*AuthIdentity, error)
    GetIdentity(ctx context.Context, identityType IdentityType, value string) (*AuthIdentity, error)

    CreatePassword(ctx context.Context, identityID uuid.UUID, hash string) error
    GetPassword(ctx context.Context, identityID uuid.UUID) (*Password, error)
    UpdatePassword(ctx context.Context, identityID uuid.UUID, hash string) error
    IncrementFailedAttempts(ctx context.Context, identityID uuid.UUID) error
    LockIdentity(ctx context.Context, identityID uuid.UUID, until time.Time) error
    DeletePassword(ctx context.Context, identityID uuid.UUID) error

    CreateOTP(ctx context.Context, identityID uuid.UUID, codeHash string, expiresAt time.Time) error
    GetLatestOTP(ctx context.Context, identityID uuid.UUID) (*OTP, error)
    MarkOTPUsed(ctx context.Context, otpID uuid.UUID) error
    DeleteExpiredOTPs(ctx context.Context) error

	MarkIdentityVerified(ctx context.Context, identityID uuid.UUID) error
	GetIdentitiesByUserID(ctx context.Context, userID uuid.UUID) ([]AuthIdentity, error)

	CreateSession(ctx context.Context, session *Session) error
    GetSessionByToken(ctx context.Context, rawToken string) (*Session, error)
    DeleteSession(ctx context.Context, id uuid.UUID) error
}



var (
    ErrNotFound   = errors.New("record not found")
    ErrLocked     = errors.New("account is locked")
    ErrOTPExpired = errors.New("otp has expired")
    ErrOTPUsed    = errors.New("otp has already been used")
)

type UserInfrastructureImpl struct {
    db *database.Database
}

func NewUserInfrastructureImpl(db *database.Database) UserInfrastructure {
    return &UserInfrastructureImpl{db: db}
}

// ============================================================
// USERS
// ============================================================

func (u *UserInfrastructureImpl) CreateUser(ctx context.Context, user *User) (*User, error) {
    query := `
        INSERT INTO users (full_name, status)
        VALUES ($1, $2)
        RETURNING id, full_name, status, created_at, updated_at, last_login_at
    `
    created := &User{}
    err := pgxscan.Get(ctx, u.db.Pool, created, query, user.FullName, user.Status)
    if err != nil {
        return nil, fmt.Errorf("CreateUser: %w", err)
    }
    return created, nil
}

func (u *UserInfrastructureImpl) GetUserByID(ctx context.Context, id uuid.UUID) (*User, error) {
    query := `
        SELECT id, full_name, status, created_at, updated_at, last_login_at
        FROM users
        WHERE id = $1 AND status != 'deleted'
    `
    user := &User{}
    err := pgxscan.Get(ctx, u.db.Pool, user, query, id)
    if pgxscan.NotFound(err) {
        return nil, ErrNotFound
    }
    if err != nil {
        return nil, fmt.Errorf("GetUserByID: %w", err)
    }
    return user, nil
}

func (u *UserInfrastructureImpl) UpdateUser(ctx context.Context, user *User) error {
    query := `
        UPDATE users
        SET full_name = $1, status = $2
        WHERE id = $3 AND status != 'deleted'
    `
    result, err := u.db.Pool.Exec(ctx, query, user.FullName, user.Status, user.ID)
    if err != nil {
        return fmt.Errorf("UpdateUser: %w", err)
    }
    if result.RowsAffected() == 0 {
        return ErrNotFound
    }
    return nil
}

func (u *UserInfrastructureImpl) DeleteUser(ctx context.Context, id uuid.UUID) error {
    query := `UPDATE users SET status = 'deleted' WHERE id = $1`
    result, err := u.db.Pool.Exec(ctx, query, id)
    if err != nil {
        return fmt.Errorf("DeleteUser: %w", err)
    }
    if result.RowsAffected() == 0 {
        return ErrNotFound
    }
    return nil
}

func (u *UserInfrastructureImpl) GetAllUsers(ctx context.Context) ([]User, error) {
    query := `
        SELECT id, full_name, status, created_at, updated_at, last_login_at
        FROM users
        WHERE status != 'deleted'
        ORDER BY created_at DESC
    `
    var users []User
    err := pgxscan.Select(ctx, u.db.Pool, &users, query)
    if err != nil {
        return nil, fmt.Errorf("GetAllUsers: %w", err)
    }
    return users, nil
}

// ============================================================
// AUTH IDENTITIES
// ============================================================

func (u *UserInfrastructureImpl) CreateIdentity(ctx context.Context, userID uuid.UUID, identityType IdentityType, value string) (*AuthIdentity, error) {
    query := `
        INSERT INTO auth_identities (user_id, type, value)
        VALUES ($1, $2, $3)
        RETURNING id, user_id, type, value, verified_at, created_at
    `
    identity := &AuthIdentity{}
    err := pgxscan.Get(ctx, u.db.Pool, identity, query, userID, identityType, value)
    if err != nil {
        return nil, fmt.Errorf("CreateIdentity: %w", err)
    }
    return identity, nil
}

func (u *UserInfrastructureImpl) GetIdentity(ctx context.Context, identityType IdentityType, value string) (*AuthIdentity, error) {
    query := `
        SELECT id, user_id, type, value, verified_at, created_at
        FROM auth_identities
        WHERE type = $1 AND value = $2
    `
    identity := &AuthIdentity{}
    err := pgxscan.Get(ctx, u.db.Pool, identity, query, identityType, value)
    if pgxscan.NotFound(err) {
        return nil, ErrNotFound
    }
    if err != nil {
        return nil, fmt.Errorf("GetIdentity: %w", err)
    }
    return identity, nil
}

func (u *UserInfrastructureImpl) GetUserByEmail(ctx context.Context, email string) (*User, error) {
    return u.getUserByIdentity(ctx, IdentityTypeEmail, email)
}

func (u *UserInfrastructureImpl) GetUserByPhoneNumber(ctx context.Context, phone string) (*User, error) {
    return u.getUserByIdentity(ctx, IdentityTypePhone, phone)
}

func (u *UserInfrastructureImpl) getUserByIdentity(ctx context.Context, identityType IdentityType, value string) (*User, error) {
    query := `
        SELECT u.id, u.full_name, u.status, u.created_at, u.updated_at, u.last_login_at
        FROM users u
        JOIN auth_identities ai ON ai.user_id = u.id
        WHERE ai.type = $1 AND ai.value = $2 AND u.status != 'deleted'
    `
    user := &User{}
    err := pgxscan.Get(ctx, u.db.Pool, user, query, identityType, value)
    if pgxscan.NotFound(err) {
        return nil, ErrNotFound
    }
    if err != nil {
        return nil, fmt.Errorf("getUserByIdentity: %w", err)
    }
    return user, nil
}

// ============================================================
// PASSWORDS
// ============================================================

func (u *UserInfrastructureImpl) CreatePassword(ctx context.Context, identityID uuid.UUID, hash string) error {
    query := `INSERT INTO passwords (identity_id, hash) VALUES ($1, $2)`
    _, err := u.db.Pool.Exec(ctx, query, identityID, hash)
    if err != nil {
        return fmt.Errorf("CreatePassword: %w", err)
    }
    return nil
}

func (u *UserInfrastructureImpl) GetPassword(ctx context.Context, identityID uuid.UUID) (*Password, error) {
    query := `
        SELECT id, identity_id, hash, failed_attempts, locked_until, updated_at
        FROM passwords
        WHERE identity_id = $1
    `
    p := &Password{}
    err := pgxscan.Get(ctx, u.db.Pool, p, query, identityID)
    if pgxscan.NotFound(err) {
        return nil, ErrNotFound
    }
    if err != nil {
        return nil, fmt.Errorf("GetPassword: %w", err)
    }
    if p.LockedUntil != nil && p.LockedUntil.After(time.Now()) {
        return nil, ErrLocked
    }
    return p, nil
}

func (u *UserInfrastructureImpl) UpdatePassword(ctx context.Context, identityID uuid.UUID, hash string) error {
    query := `
        UPDATE passwords
        SET hash = $1, failed_attempts = 0, locked_until = NULL
        WHERE identity_id = $2
    `
    result, err := u.db.Pool.Exec(ctx, query, hash, identityID)
    if err != nil {
        return fmt.Errorf("UpdatePassword: %w", err)
    }
    if result.RowsAffected() == 0 {
        return ErrNotFound
    }
    return nil
}

func (u *UserInfrastructureImpl) IncrementFailedAttempts(ctx context.Context, identityID uuid.UUID) error {
    query := `UPDATE passwords SET failed_attempts = failed_attempts + 1 WHERE identity_id = $1`
    _, err := u.db.Pool.Exec(ctx, query, identityID)
    if err != nil {
        return fmt.Errorf("IncrementFailedAttempts: %w", err)
    }
    return nil
}

func (u *UserInfrastructureImpl) LockIdentity(ctx context.Context, identityID uuid.UUID, until time.Time) error {
    query := `UPDATE passwords SET locked_until = $1 WHERE identity_id = $2`
    _, err := u.db.Pool.Exec(ctx, query, until, identityID)
    if err != nil {
        return fmt.Errorf("LockIdentity: %w", err)
    }
    return nil
}

func (u *UserInfrastructureImpl) DeletePassword(ctx context.Context, identityID uuid.UUID) error {
    query := `DELETE FROM passwords WHERE identity_id = $1`
    result, err := u.db.Pool.Exec(ctx, query, identityID)
    if err != nil {
        return fmt.Errorf("DeletePassword: %w", err)
    }
    if result.RowsAffected() == 0 {
        return ErrNotFound
    }
    return nil
}

// ============================================================
// OTPs
// ============================================================

func (u *UserInfrastructureImpl) CreateOTP(ctx context.Context, identityID uuid.UUID, codeHash string, expiresAt time.Time) error {
    query := `INSERT INTO otp_codes (identity_id, code_hash, expires_at) VALUES ($1, $2, $3)`
    _, err := u.db.Pool.Exec(ctx, query, identityID, codeHash, expiresAt)
    if err != nil {
        return fmt.Errorf("CreateOTP: %w", err)
    }
    return nil
}

func (u *UserInfrastructureImpl) GetLatestOTP(ctx context.Context, identityID uuid.UUID) (*OTP, error) {
    query := `
        SELECT id, identity_id, code_hash, expires_at, used_at, created_at
        FROM otp_codes
        WHERE identity_id = $1
          AND used_at IS NULL
          AND expires_at > NOW()
        ORDER BY created_at DESC
        LIMIT 1
    `
    otp := &OTP{}
    err := pgxscan.Get(ctx, u.db.Pool, otp, query, identityID)
    if pgxscan.NotFound(err) {
        return nil, ErrNotFound
    }
    if err != nil {
        return nil, fmt.Errorf("GetLatestOTP: %w", err)
    }
    return otp, nil
}

func (u *UserInfrastructureImpl) MarkOTPUsed(ctx context.Context, otpID uuid.UUID) error {
    query := `UPDATE otp_codes SET used_at = NOW() WHERE id = $1 AND used_at IS NULL`
    result, err := u.db.Pool.Exec(ctx, query, otpID)
    if err != nil {
        return fmt.Errorf("MarkOTPUsed: %w", err)
    }
    if result.RowsAffected() == 0 {
        return ErrOTPUsed
    }
    return nil
}

func (u *UserInfrastructureImpl) DeleteExpiredOTPs(ctx context.Context) error {
    query := `DELETE FROM otp_codes WHERE expires_at < NOW()`
    _, err := u.db.Pool.Exec(ctx, query)
    if err != nil {
        return fmt.Errorf("DeleteExpiredOTPs: %w", err)
    }
    return nil
}

func (u *UserInfrastructureImpl) MarkIdentityVerified(ctx context.Context, identityID uuid.UUID) error {
	query := `UPDATE auth_identities SET verified_at = NOW() WHERE id = $1`
	_, err := u.db.Pool.Exec(ctx, query, identityID)
	return err
}

func (u *UserInfrastructureImpl) GetIdentitiesByUserID(ctx context.Context, userID uuid.UUID) ([]AuthIdentity, error) {
	query := `SELECT id, user_id, type, value, verified_at, created_at FROM auth_identities WHERE user_id = $1`
	var identities []AuthIdentity
	err := pgxscan.Select(ctx, u.db.Pool, &identities, query, userID)
	return identities, err
}

// ============================================================
// SESSIONS
// ============================================================

func (u *UserInfrastructureImpl) CreateSession(ctx context.Context, session *Session) error {
	query := `
		INSERT INTO sessions (user_id, token_hash, device_info, expires_at)
		VALUES ($1, $2, $3, $4)
		RETURNING id, user_id, token_hash, device_info, expires_at, created_at, last_used_at
	`
	created := &Session{}
	err := pgxscan.Get(ctx, u.db.Pool, created, query,
		session.UserID,
		session.TokenHash,
		session.DeviceInfo,
		session.ExpiresAt,
	)
	if err != nil {
		return fmt.Errorf("CreateSession: %w", err)
	}
	return nil
}

// GetSessionByToken can't use a WHERE clause directly since bcrypt hashes
// are non-deterministic — we fetch recent active sessions and compare
func (u *UserInfrastructureImpl) GetSessionByToken(ctx context.Context, rawToken string) (*Session, error) {
	query := `
		SELECT id, user_id, token_hash, device_info, expires_at, created_at, last_used_at
		FROM sessions
		WHERE expires_at > NOW()
		ORDER BY created_at DESC
		LIMIT 100
	`
	var sessions []Session
	if err := pgxscan.Select(ctx, u.db.Pool, &sessions, query); err != nil {
		return nil, fmt.Errorf("GetSessionByToken: %w", err)
	}

	for i := range sessions {
		if err := bcrypt.CompareHashAndPassword([]byte(sessions[i].TokenHash), []byte(rawToken)); err == nil {
			return &sessions[i], nil
		}
	}
	return nil, ErrNotFound
}

func (u *UserInfrastructureImpl) DeleteSession(ctx context.Context, id uuid.UUID) error {
	query := `DELETE FROM sessions WHERE id = $1`
	result, err := u.db.Pool.Exec(ctx, query, id)
	if err != nil {
		return fmt.Errorf("DeleteSession: %w", err)
	}
	if result.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}