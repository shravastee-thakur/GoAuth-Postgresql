package db

import (
	"context"
	"log"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func ConnectDB(databaseURL string) *pgxpool.Pool {
	if databaseURL == "" {
		log.Fatal("DATABASE_URL environment variable is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(),5 * time.Second)
	defer cancel()

	// 1. Parse connection string into pool config
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		log.Fatal("Unable to parse DATABASE_URL:", err)
	}

	// 2. Tune pool limits (good interview talking point)
	cfg.MaxConns = 10
	cfg.MinConns = 2
	cfg.MaxConnLifetime = time.Hour

	// 3. Create the connection pool
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		log.Fatal("Unable to create connection pool:", err)
	}

	// 4. Verify Postgres is actually reachable
	if err := pool.Ping(ctx); err != nil 	{
		log.Fatal("Database ping failed:", err)
	}

	log.Println("Connected to PostgreSQL!")
	return pool
}