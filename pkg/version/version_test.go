package version

import "testing"

func TestString(t *testing.T) {
	oldVersion := Version
	oldCommit := Commit
	oldDate := Date
	defer func() {
		Version = oldVersion
		Commit = oldCommit
		Date = oldDate
	}()

	Version = "1.2.3"
	Commit = "abc"
	Date = "2024-01-01"

	got := String()
	want := "1.2.3 (abc) 2024-01-01"
	if got != want {
		t.Fatalf("String got=%q want=%q", got, want)
	}
}
