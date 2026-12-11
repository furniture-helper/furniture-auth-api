// Package domain contains core entities.
package domain

import "time"

// RoleUser is the role assigned to all users by the current authentication flow.
const RoleUser = "user"

// User is an authenticated account identified by its verified email.
type User struct {
	ID        string
	Email     string
	Role      string
	Name      string
	CreatedAt time.Time
}
