package users

import (
    "time"
    "github.com/google/uuid"
)

type Status string

const (
    StatusActive    Status = "active"
    StatusSuspended Status = "suspended"
    StatusDeleted   Status = "deleted"
)

type IdentityType string

const (
    IdentityTypeEmail IdentityType = "email"
    IdentityTypePhone IdentityType = "phone"
)

type User struct {
    ID          uuid.UUID  `json:"id"            db:"id"`
    FullName    string     `json:"full_name"     db:"full_name"`
    Status      Status     `json:"status"        db:"status"`
    CreatedAt   time.Time  `json:"created_at"    db:"created_at"`
    UpdatedAt   time.Time  `json:"updated_at"    db:"updated_at"`
    LastLoginAt *time.Time `json:"last_login_at" db:"last_login_at"` // nullable
}

type AuthIdentity struct {
    ID         uuid.UUID    `json:"id"          db:"id"`
    UserID     uuid.UUID    `json:"user_id"     db:"user_id"`
    Type       IdentityType `json:"type"        db:"type"`
    Value      string       `json:"value"       db:"value"`
    VerifiedAt *time.Time   `json:"verified_at" db:"verified_at"` 
    CreatedAt  time.Time    `json:"created_at"  db:"created_at"`
}

type Password struct {
    ID             uuid.UUID  `json:"id"              db:"id"`
    IdentityID     uuid.UUID  `json:"identity_id"     db:"identity_id"`
    Hash           string     `json:"hash"            db:"hash"`
    FailedAttempts int        `json:"failed_attempts" db:"failed_attempts"`
    LockedUntil    *time.Time `json:"locked_until"    db:"locked_until"` 
    UpdatedAt      time.Time  `json:"updated_at"      db:"updated_at"`
}

type OTP struct {
    ID         uuid.UUID  `json:"id"          db:"id"`
    IdentityID uuid.UUID  `json:"identity_id" db:"identity_id"`
    CodeHash   string     `json:"code_hash"   db:"code_hash"`
    ExpiresAt  time.Time  `json:"expires_at"  db:"expires_at"`
    UsedAt     *time.Time `json:"used_at"     db:"used_at"` 
    CreatedAt  time.Time  `json:"created_at"  db:"created_at"`
}

type Session struct {
    ID         uuid.UUID              `json:"id"           db:"id"`
    UserID     uuid.UUID              `json:"user_id"      db:"user_id"`
    TokenHash  string                 `json:"token_hash"   db:"token_hash"`
    DeviceInfo map[string]interface{} `json:"device_info"  db:"device_info"` 
    ExpiresAt  time.Time              `json:"expires_at"   db:"expires_at"`
    CreatedAt  time.Time              `json:"created_at"   db:"created_at"`
    LastUsedAt time.Time              `json:"last_used_at" db:"last_used_at"`
}