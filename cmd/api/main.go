package main

import (
	"log"
	"net/http"

	"goauth-postgres/internal/config"
	"goauth-postgres/internal/controllers"
	"goauth-postgres/internal/db"

	authMiddleware "goauth-postgres/internal/middleware"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

func main() {
	cfg := config.Load()

	pool := db.ConnectDB(cfg.DatabaseURL)
	defer pool.Close()

	authCtrl := controllers.NewAuthController(pool, cfg)

	r := chi.NewRouter()
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)

	r.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok"}`))
	})

	r.Route("/api/v1/auth", func(r chi.Router) {
		// Public routes
		r.Post("/register", authCtrl.Register)
		r.Post("/login", authCtrl.Login)
		r.Post("/refresh", authCtrl.Refresh)

		// Protected routes
		r.Group(func(r chi.Router) {
			r.Use(authMiddleware.AuthMiddleware(cfg.AccessSecret))
			r.Get("/profile", authCtrl.Profile)
		})
	})

	log.Printf("Server running on port %s\n", cfg.Port)
	log.Fatal(http.ListenAndServe(":"+cfg.Port, r))
}