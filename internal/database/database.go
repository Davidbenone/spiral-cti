package database

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

const DatabasePath = "data/spiral.db"

// Initialize the local intelligence database.
func Initialize() (*sql.DB, error) {
	if err := os.MkdirAll(
		filepath.Dir(DatabasePath), 0755,
	); err != nil {
		return nil, err
	}

	db, err := sql.Open("sqlite", DatabasePath)
	if err != nil {
		return nil, err
	}

	db.SetMaxOpenConns(1)

	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}

	if err := createTables(db); err != nil {
		db.Close()
		return nil, err
	}

	return db, nil
}

// Create the intelligence database schema.
func createTables(db *sql.DB) error {
	schema := `
	CREATE TABLE IF NOT EXISTS indicators (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		type TEXT NOT NULL,
		value TEXT NOT NULL,
		source TEXT NOT NULL,
		description TEXT,
		confidence INTEGER DEFAULT 0
			CHECK(confidence BETWEEN 0 AND 100),
		first_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
		last_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(type, value)
	);

	CREATE TABLE IF NOT EXISTS research (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		title TEXT NOT NULL,
		category TEXT NOT NULL,
		content TEXT,
		source TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS campaigns (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		category TEXT,
		description TEXT,
		first_seen DATETIME,
		last_seen DATETIME
	);

	CREATE TABLE IF NOT EXISTS threat_actors (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL UNIQUE,
		aliases TEXT,
		description TEXT,
		source TEXT
	);

	CREATE TABLE IF NOT EXISTS sources (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL UNIQUE,
		type TEXT,
		url TEXT
	);

	CREATE TABLE IF NOT EXISTS aurora_rules (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		format TEXT NOT NULL,
		content TEXT NOT NULL,
		source TEXT,
		status TEXT DEFAULT 'draft',
		confidence INTEGER DEFAULT 0
			CHECK(confidence BETWEEN 0 AND 100),
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS correlations (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		indicator_a INTEGER NOT NULL,
		indicator_b INTEGER NOT NULL,
		relationship TEXT NOT NULL,
		confidence INTEGER DEFAULT 0,
		FOREIGN KEY(indicator_a) REFERENCES indicators(id),
		FOREIGN KEY(indicator_b) REFERENCES indicators(id)
	);

	CREATE TABLE IF NOT EXISTS evidence (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		research_id INTEGER,
		type TEXT NOT NULL,
		reference TEXT NOT NULL,
		sha256 TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY(research_id) REFERENCES research(id)
	);

	CREATE INDEX IF NOT EXISTS idx_indicators_value
	ON indicators(value);
	`

	if _, err := db.Exec("PRAGMA foreign_keys = ON"); err != nil {
		return err
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(schema); err != nil {
		return err
	}

	return tx.Commit()
}

// Display the database connection status.
func Status(db *sql.DB) {
	fmt.Println()
	fmt.Println("DATABASE STATUS")
	fmt.Println("----------------------------------------")

	if err := db.Ping(); err != nil {
		fmt.Println("Status : OFFLINE")
		fmt.Println("Error  :", err)
		return
	}

	fmt.Println("Status : ONLINE")
	fmt.Println("Engine : SQLite")
	fmt.Println("Path   :", DatabasePath)
	fmt.Println("Mode   : Local")
	fmt.Println("----------------------------------------")
}

// Display intelligence statistics.
func Stats(db *sql.DB) {
	tables := []struct {
		name  string
		label string
	}{
		{"indicators", "Indicators"},
		{"research", "Research reports"},
		{"campaigns", "Campaigns"},
		{"threat_actors", "Threat actors"},
		{"sources", "Intelligence sources"},
		{"aurora_rules", "Aurora rules"},
		{"correlations", "Correlations"},
		{"evidence", "Evidence records"},
	}

	fmt.Println()
	fmt.Println("INTELLIGENCE STATISTICS")
	fmt.Println("----------------------------------------")

	for _, table := range tables {
		var count int

		err := db.QueryRow(
			"SELECT COUNT(*) FROM " + table.name,
		).Scan(&count)

		if err != nil {
			fmt.Printf("%-24s : ERROR\n", table.label)
			continue
		}

		fmt.Printf("%-24s : %d\n", table.label, count)
	}

	fmt.Println("----------------------------------------")
}
