package users

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrIdentityExists     = errors.New("email or phone already registered")
	ErrIdentityNotFound   = errors.New("no account found with that email or phone")
	ErrAccountSuspended   = errors.New("account has been suspended")
	ErrAccountDeleted     = errors.New("account not found")
)

const (
	maxFailedAttempts = 5
	lockDuration      = 15 * time.Minute
	otpExpiry         = 10 * time.Minute
	bcryptCost        = 12
)

type OTPSender interface {
	Send(ctx context.Context, to, code string) error
}

type UserService interface {
	// Registration
	RegisterWithEmail(ctx context.Context, fullName, email, password string) (*User, error)
	RegisterWithPhone(ctx context.Context, fullName, phone string) (*User, error)

	// Email + Password
	LoginWithEmailPassword(ctx context.Context, email, password string, deviceInfo map[string]interface{}) (*TokenPair, error)

	// Email + OTP
	RequestEmailOTP(ctx context.Context, email string) error
	VerifyEmailOTP(ctx context.Context, email, code string, deviceInfo map[string]interface{}) (*TokenPair, error)

	// Phone + OTP
	RequestPhoneOTP(ctx context.Context, phone string) error
	VerifyPhoneOTP(ctx context.Context, phone, code string, deviceInfo map[string]interface{}) (*TokenPair, error)

	// Token management
	RefreshToken(ctx context.Context, refreshToken string, deviceInfo map[string]interface{}) (*TokenPair, error)
	Logout(ctx context.Context, refreshToken string) error

	// User management
	GetUser(ctx context.Context, id uuid.UUID) (*User, error)
	UpdateUser(ctx context.Context, id uuid.UUID, fullName string) (*User, error)
	ChangePassword(ctx context.Context, id uuid.UUID, oldPassword, newPassword string) error
	SuspendUser(ctx context.Context, id uuid.UUID) error
	DeleteUser(ctx context.Context, id uuid.UUID) error
}

type UserServiceImpl struct {
	repo         UserInfrastructure
	smsSender    OTPSender
	emailSender  OTPSender
	tokenService *TokenService
}

func NewUserService(
	repo UserInfrastructure,
	smsSender OTPSender,
	emailSender OTPSender,
	tokenService *TokenService,
) UserService {
	return &UserServiceImpl{
		repo:         repo,
		smsSender:    smsSender,
		emailSender:  emailSender,
		tokenService: tokenService,
	}
}

// ============================================================
// REGISTRATION
// ============================================================

func (s *UserServiceImpl) RegisterWithEmail(ctx context.Context, fullName, email, password string) (*User, error) {
	_, err := s.repo.GetIdentity(ctx, IdentityTypeEmail, email)
	if err == nil {
		return nil, ErrIdentityExists
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("RegisterWithEmail: check identity: %w", err)
	}

	user, err := s.repo.CreateUser(ctx, &User{FullName: fullName, Status: StatusActive})
	if err != nil {
		return nil, fmt.Errorf("RegisterWithEmail: create user: %w", err)
	}

	identity, err := s.repo.CreateIdentity(ctx, user.ID, IdentityTypeEmail, email)
	if err != nil {
		return nil, fmt.Errorf("RegisterWithEmail: create identity: %w", err)
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		return nil, fmt.Errorf("RegisterWithEmail: hash password: %w", err)
	}
	if err := s.repo.CreatePassword(ctx, identity.ID, string(hash)); err != nil {
		return nil, fmt.Errorf("RegisterWithEmail: store password: %w", err)
	}

	return user, nil
}

func (s *UserServiceImpl) RegisterWithPhone(ctx context.Context, fullName, phone string) (*User, error) {
	_, err := s.repo.GetIdentity(ctx, IdentityTypePhone, phone)
	if err == nil {
		return nil, ErrIdentityExists
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("RegisterWithPhone: check identity: %w", err)
	}

	user, err := s.repo.CreateUser(ctx, &User{FullName: fullName, Status: StatusActive})
	if err != nil {
		return nil, fmt.Errorf("RegisterWithPhone: create user: %w", err)
	}

	if _, err = s.repo.CreateIdentity(ctx, user.ID, IdentityTypePhone, phone); err != nil {
		return nil, fmt.Errorf("RegisterWithPhone: create identity: %w", err)
	}

	if err := s.sendOTP(ctx, phone, IdentityTypePhone); err != nil {
		return nil, fmt.Errorf("RegisterWithPhone: send otp: %w", err)
	}

	return user, nil
}

// ============================================================
// EMAIL + PASSWORD LOGIN
// ============================================================

func (s *UserServiceImpl) LoginWithEmailPassword(ctx context.Context, email, password string, deviceInfo map[string]interface{}) (*TokenPair, error) {
	identity, err := s.repo.GetIdentity(ctx, IdentityTypeEmail, email)
	if errors.Is(err, ErrNotFound) {
		return nil, ErrIdentityNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("LoginWithEmailPassword: get identity: %w", err)
	}

	user, err := s.repo.GetUserByID(ctx, identity.UserID)
	if err != nil {
		return nil, fmt.Errorf("LoginWithEmailPassword: get user: %w", err)
	}
	if err := s.checkUserStatus(user); err != nil {
		return nil, err
	}

	pwRecord, err := s.repo.GetPassword(ctx, identity.ID)
	if errors.Is(err, ErrLocked) {
		return nil, ErrLocked
	}
	if errors.Is(err, ErrNotFound) {
		return nil, ErrInvalidCredentials
	}
	if err != nil {
		return nil, fmt.Errorf("LoginWithEmailPassword: get password: %w", err)
	}

	if err := bcrypt.CompareHashAndPassword([]byte(pwRecord.Hash), []byte(password)); err != nil {
		return nil, s.handleFailedAttempt(ctx, identity.ID, pwRecord.FailedAttempts)
	}

	// Reset failed attempts on success
	if err := s.repo.UpdatePassword(ctx, identity.ID, pwRecord.Hash); err != nil {
		return nil, fmt.Errorf("LoginWithEmailPassword: reset attempts: %w", err)
	}

	return s.tokenService.Issue(ctx, user.ID, deviceInfo)
}

// ============================================================
// EMAIL + OTP LOGIN
// ============================================================

func (s *UserServiceImpl) RequestEmailOTP(ctx context.Context, email string) error {
	identity, err := s.repo.GetIdentity(ctx, IdentityTypeEmail, email)
	if errors.Is(err, ErrNotFound) {
		return ErrIdentityNotFound
	}
	if err != nil {
		return fmt.Errorf("RequestEmailOTP: get identity: %w", err)
	}

	user, err := s.repo.GetUserByID(ctx, identity.UserID)
	if err != nil {
		return fmt.Errorf("RequestEmailOTP: get user: %w", err)
	}
	if err := s.checkUserStatus(user); err != nil {
		return err
	}

	return s.sendOTP(ctx, email, IdentityTypeEmail)
}

func (s *UserServiceImpl) VerifyEmailOTP(ctx context.Context, email, code string, deviceInfo map[string]interface{}) (*TokenPair, error) {
	return s.verifyOTPAndIssueTokens(ctx, email, code, IdentityTypeEmail, deviceInfo)
}

// ============================================================
// PHONE + OTP LOGIN
// ============================================================

func (s *UserServiceImpl) RequestPhoneOTP(ctx context.Context, phone string) error {
	identity, err := s.repo.GetIdentity(ctx, IdentityTypePhone, phone)
	if errors.Is(err, ErrNotFound) {
		return ErrIdentityNotFound
	}
	if err != nil {
		return fmt.Errorf("RequestPhoneOTP: get identity: %w", err)
	}

	user, err := s.repo.GetUserByID(ctx, identity.UserID)
	if err != nil {
		return fmt.Errorf("RequestPhoneOTP: get user: %w", err)
	}
	if err := s.checkUserStatus(user); err != nil {
		return err
	}

	return s.sendOTP(ctx, phone, IdentityTypePhone)
}

func (s *UserServiceImpl) VerifyPhoneOTP(ctx context.Context, phone, code string, deviceInfo map[string]interface{}) (*TokenPair, error) {
	return s.verifyOTPAndIssueTokens(ctx, phone, code, IdentityTypePhone, deviceInfo)
}

// ============================================================
// TOKEN MANAGEMENT
// ============================================================

func (s *UserServiceImpl) RefreshToken(ctx context.Context, refreshToken string, deviceInfo map[string]interface{}) (*TokenPair, error) {
	return s.tokenService.Refresh(ctx, refreshToken, deviceInfo)
}

func (s *UserServiceImpl) Logout(ctx context.Context, refreshToken string) error {
	return s.tokenService.Revoke(ctx, refreshToken)
}

// ============================================================
// USER MANAGEMENT
// ============================================================

func (s *UserServiceImpl) GetUser(ctx context.Context, id uuid.UUID) (*User, error) {
	user, err := s.repo.GetUserByID(ctx, id)
	if errors.Is(err, ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("GetUser: %w", err)
	}
	return user, nil
}

func (s *UserServiceImpl) UpdateUser(ctx context.Context, id uuid.UUID, fullName string) (*User, error) {
	user, err := s.repo.GetUserByID(ctx, id)
	if errors.Is(err, ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("UpdateUser: get: %w", err)
	}
	user.FullName = fullName
	if err := s.repo.UpdateUser(ctx, user); err != nil {
		return nil, fmt.Errorf("UpdateUser: update: %w", err)
	}
	return user, nil
}

func (s *UserServiceImpl) ChangePassword(ctx context.Context, id uuid.UUID, oldPassword, newPassword string) error {
	identities, err := s.repo.GetIdentitiesByUserID(ctx, id)
	if err != nil {
		return fmt.Errorf("ChangePassword: get identities: %w", err)
	}

	var emailIdentity *AuthIdentity
	for i := range identities {
		if identities[i].Type == IdentityTypeEmail {
			emailIdentity = &identities[i]
			break
		}
	}
	if emailIdentity == nil {
		return errors.New("no email identity found for this user")
	}

	pwRecord, err := s.repo.GetPassword(ctx, emailIdentity.ID)
	if err != nil {
		return fmt.Errorf("ChangePassword: get password: %w", err)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(pwRecord.Hash), []byte(oldPassword)); err != nil {
		return ErrInvalidCredentials
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcryptCost)
	if err != nil {
		return fmt.Errorf("ChangePassword: hash: %w", err)
	}
	return s.repo.UpdatePassword(ctx, emailIdentity.ID, string(hash))
}

func (s *UserServiceImpl) SuspendUser(ctx context.Context, id uuid.UUID) error {
	user, err := s.repo.GetUserByID(ctx, id)
	if err != nil {
		return fmt.Errorf("SuspendUser: %w", err)
	}
	user.Status = StatusSuspended
	return s.repo.UpdateUser(ctx, user)
}

func (s *UserServiceImpl) DeleteUser(ctx context.Context, id uuid.UUID) error {
	return s.repo.DeleteUser(ctx, id)
}

// ============================================================
// PRIVATE HELPERS
// ============================================================

// verifyOTPAndIssueTokens is shared by both email and phone OTP verification
func (s *UserServiceImpl) verifyOTPAndIssueTokens(ctx context.Context, value, code string, identityType IdentityType, deviceInfo map[string]interface{}) (*TokenPair, error) {
	identity, err := s.repo.GetIdentity(ctx, identityType, value)
	if errors.Is(err, ErrNotFound) {
		return nil, ErrIdentityNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("verifyOTP: get identity: %w", err)
	}

	otpRecord, err := s.repo.GetLatestOTP(ctx, identity.ID)
	if errors.Is(err, ErrNotFound) {
		return nil, ErrOTPExpired
	}
	if err != nil {
		return nil, fmt.Errorf("verifyOTP: get otp: %w", err)
	}

	if err := bcrypt.CompareHashAndPassword([]byte(otpRecord.CodeHash), []byte(code)); err != nil {
		return nil, ErrInvalidCredentials
	}

	if err := s.repo.MarkOTPUsed(ctx, otpRecord.ID); err != nil {
		return nil, fmt.Errorf("verifyOTP: mark used: %w", err)
	}

	if identity.VerifiedAt == nil {
		if err := s.repo.MarkIdentityVerified(ctx, identity.ID); err != nil {
			return nil, fmt.Errorf("verifyOTP: mark verified: %w", err)
		}
	}

	return s.tokenService.Issue(ctx, identity.UserID, deviceInfo)
}

// sendOTP generates, hashes, stores and dispatches an OTP via the right channel
func (s *UserServiceImpl) sendOTP(ctx context.Context, to string, identityType IdentityType) error {
	identity, err := s.repo.GetIdentity(ctx, identityType, to)
	if err != nil {
		return fmt.Errorf("sendOTP: get identity: %w", err)
	}

	code := generateOTPCode()
	hash, err := bcrypt.GenerateFromPassword([]byte(code), bcryptCost)
	if err != nil {
		return fmt.Errorf("sendOTP: hash: %w", err)
	}
	if err := s.repo.CreateOTP(ctx, identity.ID, string(hash), time.Now().Add(otpExpiry)); err != nil {
		return fmt.Errorf("sendOTP: store: %w", err)
	}

	// Route to the right sender
	sender := s.smsSender
	if identityType == IdentityTypeEmail {
		sender = s.emailSender
	}

	if err := sender.Send(ctx, to, code); err != nil {
		return fmt.Errorf("sendOTP: dispatch: %w", err)
	}
	return nil
}

func (s *UserServiceImpl) handleFailedAttempt(ctx context.Context, identityID uuid.UUID, currentAttempts int) error {
	if err := s.repo.IncrementFailedAttempts(ctx, identityID); err != nil {
		return fmt.Errorf("handleFailedAttempt: %w", err)
	}
	if currentAttempts+1 >= maxFailedAttempts {
		if err := s.repo.LockIdentity(ctx, identityID, time.Now().Add(lockDuration)); err != nil {
			return fmt.Errorf("handleFailedAttempt: lock: %w", err)
		}
		return ErrLocked
	}
	return ErrInvalidCredentials
}

func (s *UserServiceImpl) checkUserStatus(user *User) error {
	switch user.Status {
	case StatusSuspended:
		return ErrAccountSuspended
	case StatusDeleted:
		return ErrAccountDeleted
	default:
		return nil
	}
}