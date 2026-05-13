package database

import (
    "context"
    "fmt"
    "time"

    "github.com/jackc/pgx/v5/pgxpool"
)

type Database struct {
    Pool *pgxpool.Pool
}

func NewDatabase(ctx context.Context, dbURL string) (*Database, error) {
    config, err := pgxpool.ParseConfig(dbURL)
    if err != nil {
        return nil, fmt.Errorf("failed to parse database config: %w", err)
    }

    // Pool tuning
    config.MaxConns = 25
    config.MinConns = 5
    config.MaxConnLifetime = 1 * time.Hour
    config.MaxConnIdleTime = 30 * time.Minute
    config.HealthCheckPeriod = 1 * time.Minute

    pool, err := pgxpool.NewWithConfig(ctx, config)
    if err != nil {
        return nil, fmt.Errorf("failed to create connection pool: %w", err)
    }

    // Validate the connection is actually reachable
    if err := pool.Ping(ctx); err != nil {
        pool.Close()
        return nil, fmt.Errorf("database unreachable: %w", err)
    }

    return &Database{Pool: pool}, nil
}

func (d *Database) Close() {
    d.Pool.Close()
}

func (d *Database) Ping(ctx context.Context) error {
    return d.Pool.Ping(ctx)
}