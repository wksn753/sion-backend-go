package users

import (
	"crypto/rand"
	"fmt"
)

// generateOTPCode produces a cryptographically random 6-digit code
func generateOTPCode() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	// Fold into 6 digits
	n := int(b[0])<<24 | int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if n < 0 {
		n = -n
	}
	return fmt.Sprintf("%06d", n%1000000)
}