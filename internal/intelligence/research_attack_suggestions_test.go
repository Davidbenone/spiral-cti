package intelligence

import (
	"database/sql"
	"testing"

	_ "modernc.org/sqlite"
)

func TestResearchAttackSuggestions(t *testing.T) {
	db, err := sql.Open("sqlite", t.TempDir()+"/research.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(`CREATE TABLE research (id INTEGER PRIMARY KEY, title TEXT NOT NULL, content TEXT);
		CREATE TABLE indicators (id INTEGER PRIMARY KEY, type TEXT NOT NULL, value TEXT NOT NULL);
		INSERT INTO research VALUES
			(1, 'Bank smishing', 'Received an SMS.'),
			(2, 'Callback phishing', 'Only a callback number was recorded.'),
			(3, 'Bank phishing', 'The phishing SMS included a link.'),
			(4, 'Phone calls', 'Received a phishing phone call.'),
			(5, 'Phishing training', 'If the phishing SMS contained a link, review it.'),
			(6, 'Other phishing', ''),
			(7, 'No phishing found', 'Received an SMS for an appointment.'),
			(8, 'Message review', 'The phishing SMS included a link? No, it contained only a callback number.'),
			(9, 'Phone review', 'Received a phishing call was ruled out after verifying the caller.'),
			(10, 'Caso em português', 'Recebi um SMS de phishing com um link.'),
			(11, 'Message variant', 'The victim received a phishing SMS which included a link.'),
			(12, 'Phishing investigation', '');
		INSERT INTO indicators VALUES (1,'phone','+15550123456'),(2,'domain','example.test'),
			(3,'url','https://example.test/');`)
	if err != nil {
		t.Fatal(err)
	}
	if err := InitializeResearch(db); err != nil {
		t.Fatal(err)
	}
	if err := InitAssessment(db); err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO research_indicators(research_id,indicator_id) VALUES (2,1),(6,2),(12,3);
		INSERT INTO research_assessment_log(research_id,indicator_id,assessment,confidence,rationale)
		VALUES (2,1,'SUSPICIOUS',85,'Callback number seen in a suspected phishing SMS.'),
		(6,2,'MALICIOUS',95,'Phishing page suspected'),
		(6,2,'BENIGN',100,'Assessment revised'),
		(12,3,'SUSPICIOUS',80,'A phishing page was ruled out.');`)
	if err != nil {
		t.Fatal(err)
	}
	wantIDs := []string{"T1566", "T1566", "T1566.002", "T1566.004", "", "", "", "", "", "T1566.002", "T1566.002", ""}
	for i, want := range wantIDs {
		id := int64(i + 1)
		_, drafts, err := SuggestResearchTechniques(db, id)
		if err != nil {
			t.Fatalf("case %d: %v", id, err)
		}
		if want == "" {
			if len(drafts) != 0 {
				t.Errorf("case %d produced unsupported drafts: %v", id, drafts)
			}
		} else if len(drafts) != 1 || drafts[0].ID != want || drafts[0].Status != "suspected" || drafts[0].Note == "" {
			t.Errorf("case %d drafts = %v, want %s suspected with evidence", id, drafts, want)
		}
	}
	if _, saved, err := ResearchTechniques(db, 2); err != nil || len(saved) != 0 {
		t.Fatalf("listing drafts wrote an assessment: %v, %v", saved, err)
	}
	if err := AcceptResearchTechnique(db, 2, "T1566.004"); err == nil {
		t.Fatal("accepted a voice technique based on a phone number alone")
	}
	if err := AcceptResearchTechnique(db, 8, "T1566.002"); err == nil {
		t.Fatal("accepted a link suggestion from a question that the report ruled out")
	}
	if err := AcceptResearchTechnique(db, 2, "t1566"); err != nil {
		t.Fatal(err)
	}
	if err := SetResearchTechnique(db, 2, "T1566", "confirmed", "Analyst reviewed the source"); err != nil {
		t.Fatal(err)
	}
	if err := AcceptResearchTechnique(db, 2, "T1566"); err == nil {
		t.Fatal("accepted a suggestion after a manual assessment was recorded")
	}
	if _, saved, err := ResearchTechniques(db, 2); err != nil || len(saved) != 1 || saved[0].Status != "confirmed" {
		t.Fatalf("analyst assessment was overwritten: %v, %v", saved, err)
	}
}
