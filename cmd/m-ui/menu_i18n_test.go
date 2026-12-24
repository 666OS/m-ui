package main

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMenuLanguageSubmenuSwitchBackAndIgnoreL(t *testing.T) {
	dir := t.TempDir()
	prefPath := filepath.Join(dir, "m-ui", "menu-lang")
	state := newMenuLangState(prefPath)

	var out bytes.Buffer
	input := strings.Join([]string{
		"L",
		"l",
		"10",
		"9", "3", "abc", "2",
		"5", "n",
		"2", "0",
		"9", "0",
		"9", "1",
		"0",
	}, "\n") + "\n"
	reader := bufio.NewReader(strings.NewReader(input))
	dispatch := menuActionWithLang(context.Background(), reader, &out, false, false, state, func(...string) error {
		return nil
	}, func(...string) error {
		return nil
	})
	if err := runInteractiveMenuWithLang(context.Background(), reader, &out, false, false, state, dispatch); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	text := out.String()
	for _, want := range []string{
		"9  Language",
		"99 Uninstall",
		"Select › ",
		`Invalid selection "L".`,
		`Invalid selection "l".`,
		`Invalid selection "10".`,
		"1  English (current)",
		"2  简体中文",
		`Invalid selection "3".`,
		`Invalid selection "abc".`,
		"9  语言",
		"99 卸载",
		"请选择 › ",
		"2  简体中文（当前）",
		"确认立即离线重置管理员密码？",
		"已取消。",
		"服务控制",
		"返回",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in output:\n%s", want, text)
		}
	}
	if strings.Contains(text, "L  Language") {
		t.Fatalf("did not expect L row in main menu:\n%s", text)
	}
	if state.get() != menuLangEN {
		t.Fatalf("expected switched back to en, got %q", state.get())
	}
	saved, err := os.ReadFile(prefPath)
	if err != nil {
		t.Fatalf("expected preference file saved: %v", err)
	}
	if strings.TrimSpace(string(saved)) != "en" {
		t.Fatalf("expected saved 'en', got %q", string(saved))
	}
}

func TestMenuLanguagePersistenceAndCorruptFallback(t *testing.T) {
	dir := t.TempDir()
	prefPath := filepath.Join(dir, "m-ui", "menu-lang")

	// Set to zh and persist.
	s1 := newMenuLangState(prefPath)
	if s1.get() != menuLangEN {
		t.Fatalf("expected default en, got %q", s1.get())
	}
	if err := s1.set(menuLangZH); err != nil {
		t.Fatalf("expected set zh nil err, got %v", err)
	}

	// Reopen restores zh.
	s2 := newMenuLangState(prefPath)
	if s2.get() != menuLangZH {
		t.Fatalf("expected restored zh, got %q", s2.get())
	}

	// Corrupt value falls back gracefully to en.
	if err := os.WriteFile(prefPath, []byte("fr-INVALID\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s3 := newMenuLangState(prefPath)
	if s3.get() != menuLangEN {
		t.Fatalf("expected fallback to en on corrupt file, got %q", s3.get())
	}
}

func TestMenuLanguageUnwritablePathStillSwitchesInSession(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	prefPath := filepath.Join(blocker, "menu-lang")
	state := newMenuLangState(prefPath)

	var out bytes.Buffer
	reader := bufio.NewReader(strings.NewReader("9\n2\n0\n"))
	dispatch := menuActionWithLang(context.Background(), reader, &out, false, false, state, func(...string) error {
		return nil
	}, func(...string) error {
		return nil
	})
	if err := runInteractiveMenuWithLang(context.Background(), reader, &out, false, false, state, dispatch); err != nil {
		t.Fatalf("unwritable pref path must not fail menu: %v", err)
	}
	if state.get() != menuLangZH {
		t.Fatalf("expected in-session switch to zh despite write failure, got %q", state.get())
	}
	if !strings.Contains(out.String(), "偏好未能保存") {
		t.Fatalf("expected save-failed notice in output:\n%s", out.String())
	}
}
