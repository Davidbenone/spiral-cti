package intelligence

import (
	"database/sql"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestResearchSuggestionsUseCaseEvidenceAndCurrentAssessments(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(`CREATE TABLE research (id INTEGER PRIMARY KEY, title TEXT NOT NULL, content TEXT);
		CREATE TABLE indicators (id INTEGER PRIMARY KEY, type TEXT NOT NULL, value TEXT NOT NULL);
		INSERT INTO research VALUES
			(1, 'Case with a documented message', '- Received an SMS with a link.'),
			(2, 'Callback investigation', 'Callback phone number noted. No SMS received.'),
			(3, 'Case with analyst ATT&CK mapping', '');
		INSERT INTO indicators VALUES (1,'domain','bank-login.example'),
			(2,'ipv4','192.0.2.33'),(3,'domain','withdrawn.example'),
			(4,'domain','benign.example'),(5,'phone','+15550123456'),
			(6,'telegram_username','@example_account');`)
	if err != nil {
		t.Fatal(err)
	}
	if err := InitializeResearch(db); err != nil {
		t.Fatal(err)
	}
	if err := InitAssessment(db); err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO research_indicators(research_id,indicator_id) VALUES (1,1),(1,2),(1,4),(1,6),(2,5);
		INSERT INTO research_assessment_log(research_id,indicator_id,assessment,confidence,rationale)
		VALUES (1,1,'MALICIOUS',100,'Observed in evidence'),(1,2,'SUSPICIOUS',80,'Shared CDN address'),
		       (1,3,'MALICIOUS',90,'Approval subsequently withdrawn'),
		       (1,4,'SUSPICIOUS',80,'Initial assessment'),(1,4,'BENIGN',100,'Reassessed'),
		       (1,6,'SUSPICIOUS',80,'Role unclear'),(2,5,'SUSPICIOUS',70,'Callback number noted');`)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetResearchTechnique(db, 3, "T1566.004", "suspected", "Analyst note"); err != nil {
		t.Fatal(err)
	}
	notes, err := SuggestResearchModelNotes(db, 1)
	if err != nil || len(notes) != 2 || notes[0].Field != "delivery" || notes[1].Field != "infrastructure" {
		t.Fatalf("case 1 notes=%v error=%v", notes, err)
	}
	if !strings.Contains(notes[1].Note, "bank-login[.]example") ||
		strings.Contains(notes[1].Note, "192") || strings.Contains(notes[1].Note, "withdrawn") ||
		strings.Contains(notes[1].Note, "benign") || strings.Contains(notes[1].Note, "@") {
		t.Errorf("unexpected infrastructure sources: %s", notes[1].Note)
	}
	for _, note := range notes {
		if note.Status != "suspected" {
			t.Errorf("automatic draft status = %q", note.Status)
		}
	}
	notes, err = SuggestResearchModelNotes(db, 2)
	if err != nil || len(notes) != 1 || notes[0].Field != "infrastructure" {
		t.Fatalf("phone alone inferred delivery: %v, %v", notes, err)
	}
	notes, err = SuggestResearchModelNotes(db, 3)
	if err != nil || len(notes) != 1 || notes[0].Field != "delivery" || !strings.Contains(notes[0].Note, "ATT&CK") {
		t.Fatalf("missing source-specific technique suggestion: %v, %v", notes, err)
	}
	_, saved, err := ResearchModels(db, 2)
	if err != nil || len(saved) != 0 {
		t.Fatalf("suggestions were written without approval: %v, %v", saved, err)
	}
}

func TestReportsSMSDelivery(t *testing.T) {
	for _, report := range []string{"- Received an SMS from the sender.", "A vítima recebeu um SMS.\r\n"} {
		if !reportsSMSDelivery(report) {
			t.Errorf("expected a delivery suggestion for %q", report)
		}
	}
	for _, report := range []string{"No SMS received.", "If a victim received an SMS, review it.", "Received an SMS-like sample for testing.", "Callback number recorded."} {
		if reportsSMSDelivery(report) {
			t.Errorf("unexpected delivery suggestion for %q", report)
		}
	}
}
