package intelligence

import (
	"database/sql"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestResearchModelsExistingCaseAndLifecycle(t *testing.T) {
	db, err := sql.Open("sqlite", t.TempDir()+"/research.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(`CREATE TABLE research (id INTEGER PRIMARY KEY, title TEXT NOT NULL);
		INSERT INTO research (id, title) VALUES (1, 'Existing case'), (2, 'Separate case');`)
	if err != nil {
		t.Fatal(err)
	}
	if err := InitializeResearch(db); err != nil {
		t.Fatal(err)
	}
	if err := InitializeResearch(db); err != nil {
		t.Fatalf("reopening the database: %v", err)
	}

	title, entries, err := ResearchModels(db, 1)
	if err != nil || title != "Existing case" || len(entries) != 0 {
		t.Fatalf("existing case: title=%q notes=%v error=%v", title, entries, err)
	}
	for _, entry := range []ResearchModelNote{
		{"chain", "delivery", "suspected", "Message reported"},
		{"CHAIN", "DELIVERY", "CONFIRMED", "Message preserved"},
		{"diamond", "infrastructure", "suspected", "Domain in the message"},
	} {
		if err := SetResearchModelNote(db, 1, entry); err != nil {
			t.Fatal(err)
		}
	}
	if err := SetResearchTechnique(db, 1, "T1566.004", "suspected", "Case note"); err != nil {
		t.Fatal(err)
	}
	if err := SetResearchModelNote(db, 2, ResearchModelNote{"diamond", "victim", "confirmed", "Separate case evidence"}); err != nil {
		t.Fatal(err)
	}

	_, entries, err = ResearchModels(db, 1)
	if err != nil || len(entries) != 3 {
		t.Fatalf("notes=%v error=%v", entries, err)
	}
	if entries[0].Model != "attack" || entries[1].Status != "confirmed" || entries[1].Note != "Message preserved" {
		t.Fatalf("combined view should contain ATT&CK and updated delivery: %v", entries)
	}
	if err := RemoveResearchModelNote(db, 1, "diamond", "infrastructure"); err != nil {
		t.Fatal(err)
	}
	_, entries, err = ResearchModels(db, 1)
	if err != nil || len(entries) != 2 {
		t.Fatalf("notes after removal=%v error=%v", entries, err)
	}
	deleted, err := DeleteResearch(db, 1, func(string) bool { return true })
	if err != nil || !deleted {
		t.Fatalf("delete existing case: deleted=%v error=%v", deleted, err)
	}
	var count int
	if err := db.QueryRow("SELECT count(*) FROM research_model_notes WHERE research_id=1").Scan(&count); err != nil || count != 0 {
		t.Fatalf("expected deleted case's notes to be gone: count=%d error=%v", count, err)
	}
	_, entries, err = ResearchModels(db, 2)
	if err != nil || len(entries) != 1 || entries[0].Field != "victim" {
		t.Fatalf("separate case notes=%v error=%v", entries, err)
	}
}

func TestResearchModelRejectsInvalidNotes(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE research (id INTEGER PRIMARY KEY, title TEXT NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	if err := InitializeResearch(db); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		entry ResearchModelNote
		error string
	}{
		{ResearchModelNote{"typo", "delivery", "confirmed", "Note"}, "unknown model"},
		{ResearchModelNote{"chain", "victim", "confirmed", "Note"}, "unknown chain field"},
		{ResearchModelNote{"diamond", "victim", "guess", "Note"}, "status must be"},
		{ResearchModelNote{"diamond", "victim", "confirmed", "   "}, "evidence note"},
		{ResearchModelNote{"diamond", "victim", "confirmed", "Note\x1b[A"}, "printable text"},
		{ResearchModelNote{"chain", "delivery", "confirmed", "Note"}, "investigation 9 not found"},
	} {
		err := SetResearchModelNote(db, 9, tc.entry)
		if err == nil || !strings.Contains(err.Error(), tc.error) {
			t.Errorf("%v returned %v, want %q", tc.entry, err, tc.error)
		}
	}
}

func TestSaveResearchModelEditsRollsBackOnConflict(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE research (id INTEGER PRIMARY KEY, title TEXT NOT NULL); INSERT INTO research VALUES (4, 'Test')"); err != nil {
		t.Fatal(err)
	}
	if err := InitializeResearch(db); err != nil {
		t.Fatal(err)
	}
	initial := ResearchModelNote{"diamond", "infrastructure", "suspected", "Old evidence"}
	concurrent := ResearchModelNote{"diamond", "infrastructure", "confirmed", "Saved elsewhere"}
	if err := SetResearchModelNote(db, 4, concurrent); err != nil {
		t.Fatal(err)
	}
	edits := []ResearchModelEdit{
		{After: ResearchModelNote{"chain", "delivery", "confirmed", "Stored SMS"}},
		{Before: &initial, After: ResearchModelNote{"diamond", "infrastructure", "suspected", "Stale draft"}},
	}
	if err := SaveResearchModelEdits(db, 4, edits); err == nil || !strings.Contains(err.Error(), "has changed") {
		t.Fatalf("expected a conflict, got %v", err)
	}
	if _, notes, err := ResearchModels(db, 4); err != nil || len(notes) != 1 || notes[0] != concurrent {
		t.Fatalf("draft changed the case despite conflict: %v, %v", notes, err)
	}
	edits[1].Before = &concurrent
	if err := SaveResearchModelEdits(db, 4, edits); err != nil {
		t.Fatal(err)
	}
	if _, notes, err := ResearchModels(db, 4); err != nil || len(notes) != 2 || notes[0] != edits[0].After || notes[1] != edits[1].After {
		t.Fatalf("draft was not saved together: %v, %v", notes, err)
	}
}
