package models

import "time"

type User struct {
	ID           	int     	`json:"id"`
	Name         	string  	`json:"name"`
	Email        	string  	`json:"email"`
	PasswordHash 	string  	`json:"-"`
	RefreshToken 	*string 	`json:"-"`  // Pointer because this SQL column can be NULL
	CreatedAt     	time.Time 	`json:"created_at"`
	UpdatedAt 		time.Time 	`json:"updated_at"`
}