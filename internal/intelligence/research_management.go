package intelligence

import (
	"database/sql"
	"fmt"
	"strings"
)

func RenameResearch(db *sql.DB, id int64, title string) error {
	title = strings.TrimSpace(title)

	if title == "" {
		return fmt.Errorf("research title cannot be empty")
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var oldTitle string

	err = tx.QueryRow(
		"SELECT title FROM research WHERE id = ?",
		id,
	).Scan(&oldTitle)

	if err == sql.ErrNoRows {
		return fmt.Errorf("research ID %d not found", id)
	}

	if err != nil {
		return err
	}

	_, err = tx.Exec(
		"UPDATE research SET title = ? WHERE id = ?",
		title,
		id,
	)

	if err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return err
	}

	fmt.Println()
	fmt.Println("[+] Research successfully renamed")
	fmt.Printf("Research ID : %d\n", id)
	fmt.Printf("Old title   : %s\n", oldTitle)
	fmt.Printf("New title   : %s\n", title)

	return nil
}
