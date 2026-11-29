package controllers

import (
	"context"
	"encoding/json"
	"errors"

	"goauth-postgres/internal/config"
	"goauth-postgres/internal/middleware"
	"goauth-postgres/internal/models"
	"goauth-postgres/internal/utils"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type AuthController struct {
	DB     *pgxpool.Pool
	Config *config.Config
}

func NewAuthController(db *pgxpool.Pool, cfg *config.Config) *AuthController {
	return &AuthController{
		DB:     db,
		Config: cfg,
	}
}

// POST /api/v1/auth/register
func (ac *AuthController) Register(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     string `json:"name"`
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		utils.WriteError(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	if req.Name == "" || req.Email == "" || req.Password == "" {
		utils.WriteError(w, http.StatusBadRequest, "Name, email, and password are required")
		return
	}

	hashedPassword, err := utils.HashPassword(req.Password)
	if err != nil {
		utils.WriteError(w, http.StatusInternalServerError, "Failed to hash password")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	// Insert user and return the DB-generated id and timestamps in one query
	query := `
		INSERT INTO users (name, email, password_hash)
		VALUES ($1, $2, $3)
		RETURNING id, created_at, updated_at
	`

	user := models.User{
		Name:  req.Name,
		Email: req.Email,
	}

	err = ac.DB.QueryRow(ctx, query, req.Name, req.Email, hashedPassword).
		Scan(&user.ID, &user.CreatedAt, &user.UpdatedAt)

	if err != nil {
		// Postgres error code "23505" = unique_violation (duplicate email)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			utils.WriteError(w, http.StatusConflict, "Email already registered")
			return
		}
		utils.WriteError(w, http.StatusInternalServerError, "Failed to create user")
		return
	}

	utils.WriteJSON(w, http.StatusCreated, map[string]any{
		"message": "User registered successfully",
		"user":    user,
	})
}

// POST /api/v1/auth/login
func (ac *AuthController) Login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		utils.WriteError(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	// 1. Fetch user by email
	query := `
		SELECT id, name, email, password_hash, created_at, updated_at
		FROM users
		WHERE email = $1
	`

	var user models.User
	err := ac.DB.QueryRow(ctx, query, req.Email).Scan(
		&user.ID,
		&user.Name,
		&user.Email,
		&user.PasswordHash,
		&user.CreatedAt,
		&user.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			utils.WriteError(w, http.StatusUnauthorized, "Invalid email or password")
			return
		}
		utils.WriteError(w, http.StatusInternalServerError, "Database error")
		return
	}

	// 2. Verify password
	if !utils.CheckPassword(req.Password, user.PasswordHash) {
		utils.WriteError(w, http.StatusUnauthorized, "Invalid email or password")
		return
	}

	// 3. Generate tokens (strconv.Itoa converts int ID to string for JWT)
	accessToken, refreshToken, err := utils.GenerateToken(
		strconv.Itoa(user.ID),
		user.Email,
		ac.Config.AccessSecret,
		ac.Config.RefreshSecret,
	)
	if err != nil {
		utils.WriteError(w, http.StatusInternalServerError, "Failed to generate tokens")
		return
	}

	// 4. Save refresh token in Postgres
	updateQuery := `
		UPDATE users
		SET refresh_token = $1, updated_at = NOW()
		WHERE id = $2
	`
	if _, err := ac.DB.Exec(ctx, updateQuery, refreshToken, user.ID); err != nil {
		utils.WriteError(w, http.StatusInternalServerError, "Failed to save session")
		return
	}

	utils.WriteJSON(w, http.StatusOK, map[string]any{
		"access_token":  accessToken,
		"refresh_token": refreshToken,
		"user":          user,
	})
}

// POST /api/v1/auth/refresh
func (ac *AuthController) Refresh(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.RefreshToken == "" {
		utils.WriteError(w, http.StatusBadRequest, "Refresh token is required")
		return
	}

	// 1. Validate refresh token signature & expiry
	claims, err := utils.ValidateToken(req.RefreshToken, ac.Config.RefreshSecret)
	if err != nil {
		utils.WriteError(w, http.StatusUnauthorized, "Invalid or expired refresh token")
		return
	}

	userID, err := strconv.Atoi(claims.UserID)
	if err != nil {
		utils.WriteError(w, http.StatusUnauthorized, "Invalid user ID")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	// 2. Fetch stored refresh_token from Postgres
	var email string
	var storedToken *string
	query := `SELECT email, refresh_token FROM users WHERE id = $1`
	err = ac.DB.QueryRow(ctx, query, userID).Scan(&email, &storedToken)
	if err != nil || storedToken == nil || *storedToken != req.RefreshToken {
		utils.WriteError(w, http.StatusUnauthorized, "Refresh token revoked or invalid")
		return
	}

	// 3. Rotate: issue fresh Access & Refresh tokens
	newAccess, newRefresh, err := utils.GenerateToken(
		strconv.Itoa(userID),
		email,
		ac.Config.AccessSecret,
		ac.Config.RefreshSecret,
	)
	if err != nil {
		utils.WriteError(w, http.StatusInternalServerError, "Failed to generate tokens")
		return
	}

	// 4. Save new refresh token in Postgres
	updateQuery := `UPDATE users SET refresh_token = $1, updated_at = NOW() WHERE id = $2`
	if _, err := ac.DB.Exec(ctx, updateQuery, newRefresh, userID); err != nil {
		utils.WriteError(w, http.StatusInternalServerError, "Failed to update session")
		return
	}

	utils.WriteJSON(w, http.StatusOK, map[string]string{
		"access_token":  newAccess,
		"refresh_token": newRefresh,
	})
}

// GET /api/v1/auth/profile (Protected)
func (ac *AuthController) Profile(w http.ResponseWriter, r *http.Request) {
	claims, ok := r.Context().Value(middleware.UserContextKey).(*utils.Claims)
	if !ok {
		utils.WriteError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	utils.WriteJSON(w, http.StatusOK, map[string]any{
		"user_id": claims.UserID,
		"email":   claims.Email,
	})
}