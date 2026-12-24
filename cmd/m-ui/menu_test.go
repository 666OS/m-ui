package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestInteractiveMenuDispatchInvalidAndEOF(t *testing.T) {
	var called []string
	var out bytes.Buffer

	input := "88\n1\n\n8\n\n0\n"
	err := runInteractiveMenu(context.Background(), bufio.NewReader(strings.NewReader(input)), &out, func(choice string) (bool, error) {
		called = append(called, choice)
		return true, nil
	})
	if err != nil {
		t.Fatalf("unexpected menu error: %v", err)
	}
	if strings.Join(called, ",") != "1,8" {
		t.Fatalf("expected dispatched choices [1,8], got %v", called)
	}
	if !strings.Contains(out.String(), `Invalid selection "88".`) {
		t.Fatalf("expected invalid option warning, got:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "Press Enter to continue...") {
		t.Fatalf("expected continue prompt, got:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "1  Service Status") || !strings.Contains(out.String(), "0  Exit") {
		t.Fatalf("menu items missing in output:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "███╗   ███╗") || !strings.Contains(out.String(), "Access & Security") || !strings.Contains(out.String(), "Select › ") {
		t.Fatalf("banner/groups/prompt missing in output:\n%s", out.String())
	}
	if strings.Contains(out.String(), "\033[") {
		t.Fatalf("expected plain text without ANSI escapes on buffer output, got:\n%s", out.String())
	}

	origVer := Version
	Version = "0.1.0"
	t.Cleanup(func() { Version = origVer })
	var colored bytes.Buffer
	printMenu(&colored, true)
	if !strings.Contains(colored.String(), "Mihomo Control Panel · v0.1.0") {
		t.Fatalf("expected normalized dynamic version v0.1.0, got:\n%s", colored.String())
	}
	if !strings.Contains(colored.String(), ansiIndigo) || !strings.Contains(colored.String(), ansiRed) || !strings.Contains(colored.String(), ansiBold) || !strings.Contains(colored.String(), ansiDim) {
		t.Fatalf("expected ANSI color codes when useColor=true, got:\n%q", colored.String())
	}
	Version = "dev"
	var plainDev bytes.Buffer
	printMenu(&plainDev, false)
	if !strings.Contains(plainDev.String(), "Mihomo Control Panel · dev") || strings.Contains(plainDev.String(), "\033[") {
		t.Fatalf("expected plain dev version line without ANSI, got:\n%s", plainDev.String())
	}

	out.Reset()
	if err := runInteractiveMenu(context.Background(), bufio.NewReader(strings.NewReader("")), &out, func(string) (bool, error) {
		t.Fatal("dispatch must not be called on EOF")
		return false, nil
	}); err != nil {
		t.Fatalf("expected nil on EOF, got %v", err)
	}
}

func TestInteractiveMenuSubmenusAndBack(t *testing.T) {
	var selfCalls []string
	var journalCalls []string
	var out bytes.Buffer

	input := strings.Join([]string{
		"2", "9", "0",
		"4", "2", "y", "",
		"7", "0",
		"3", "2", "",
		"2", "2", "0",
		"0",
	}, "\n") + "\n"

	reader := bufio.NewReader(strings.NewReader(input))
	dispatch := menuActionWithRunners(
		context.Background(),
		reader,
		&out,
		false,
		func(args ...string) error {
			selfCalls = append(selfCalls, strings.Join(args, " "))
			return nil
		},
		func(args ...string) error {
			journalCalls = append(journalCalls, strings.Join(args, " "))
			return nil
		},
	)
	if err := runInteractiveMenu(context.Background(), reader, &out, dispatch); err != nil {
		t.Fatalf("submenu flow error: %v", err)
	}

	rendered := out.String()
	for _, want := range []string{
		"Service Control", "1  Start", "2  Stop", "3  Restart",
		"Access Paths", "1  Show Paths", "2  Rotate Web Path", "3  Rotate Sub Path",
		"Mihomo Core", "1  Core Status", "2  Update Core",
		"View Logs", "1  Last 50 Lines", "2  Follow Live",
		"0  Back", "Select › ",
		`Invalid selection "9".`,
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("expected %q in submenu output, got:\n%s", want, rendered)
		}
	}
	for _, forbidden := range []string{"Action [", "Paths [", "Core [", "\033["} {
		if strings.Contains(rendered, forbidden) {
			t.Fatalf("unexpected %q in submenu output:\n%s", forbidden, rendered)
		}
	}

	if got := strings.Join(selfCalls, ","); got != "paths set --rotate-web" {
		t.Fatalf("expected only confirmed rotate-web call, got %q", got)
	}
	if got := strings.Join(journalCalls, ","); got != "-u m-ui.service -f" {
		t.Fatalf("expected follow-live journalctl call, got %q", got)
	}
	if got := strings.Count(rendered, "Press Enter to continue..."); got != 2 {
		t.Fatalf("expected exactly 2 continue prompts (0 Back & cancel must skip), got %d", got)
	}

	var coloredSub bytes.Buffer
	renderSubmenu(&coloredSub, "Service Control", []menuItem{{key: "1", label: "Start"}, {key: "2", label: "Stop", danger: true}}, true)
	if !strings.Contains(coloredSub.String(), ansiBold) || !strings.Contains(coloredSub.String(), ansiIndigo) || !strings.Contains(coloredSub.String(), ansiRed) || !strings.Contains(coloredSub.String(), ansiDim) {
		t.Fatalf("expected ANSI styling on colored submenu, got %q", coloredSub.String())
	}
}

func TestInteractiveMenuAltScreenAndFlash(t *testing.T) {
	var out bytes.Buffer
	input := strings.Join([]string{
		"88",
		"5", "n",
		"8", "",
		"0",
	}, "\n") + "\n"

	reader := bufio.NewReader(strings.NewReader(input))
	dispatch := menuActionWithRunnersOpts(
		context.Background(),
		reader,
		&out,
		false,
		true,
		func(args ...string) error {
			return nil
		},
		func(args ...string) error {
			return nil
		},
	)
	if err := runInteractiveMenuWithOpts(context.Background(), reader, &out, false, true, dispatch); err != nil {
		t.Fatalf("unexpected alt-screen menu error: %v", err)
	}

	rendered := out.String()
	if !strings.HasPrefix(rendered, ansiAltEnter) {
		t.Fatalf("expected output to start with alt-screen enter sequence, got prefix %q", rendered[:min(len(rendered), 16)])
	}
	if !strings.HasSuffix(rendered, ansiAltLeave) {
		t.Fatalf("expected output to end with alt-screen leave sequence, got suffix %q", rendered[max(0, len(rendered)-16):])
	}
	if got := strings.Count(rendered, ansiClear); got < 5 {
		t.Fatalf("expected clear sequence on each frame and action, got %d", got)
	}
	if !strings.Contains(rendered, "Doctor Check") {
		t.Fatalf("expected action screen title for Doctor Check")
	}

	frames := strings.Split(rendered, ansiClear)
	if got := strings.Count(rendered, `Invalid selection "88".`); got != 1 {
		t.Fatalf("expected invalid option flash exactly once, got %d", got)
	}
	if got := strings.Count(rendered, "Cancelled."); got != 1 {
		t.Fatalf("expected Cancelled. flash exactly once, got %d", got)
	}
	if len(frames) < 5 {
		t.Fatalf("expected at least 5 cleared frames, got %d", len(frames))
	}
	if !strings.Contains(frames[2], `Invalid selection "88".`) {
		t.Fatalf("expected invalid option flash in frame 2, got:\n%s", frames[2])
	}
	if !strings.Contains(frames[3], "Cancelled.") {
		t.Fatalf("expected Cancelled. flash in frame 3, got:\n%s", frames[3])
	}
	if strings.Contains(frames[len(frames)-1], "Cancelled.") || strings.Contains(frames[len(frames)-1], "Invalid selection") {
		t.Fatalf("expected flash to clear on subsequent frame, got:\n%s", frames[len(frames)-1])
	}

	var plain bytes.Buffer
	plainReader := bufio.NewReader(strings.NewReader("88\n5\nn\n0\n"))
	plainDispatch := menuActionWithRunnersOpts(context.Background(), plainReader, &plain, false, false, func(...string) error { return nil }, func(...string) error { return nil })
	if err := runInteractiveMenuWithOpts(context.Background(), plainReader, &plain, false, false, plainDispatch); err != nil {
		t.Fatalf("unexpected plain menu error: %v", err)
	}
	for _, seq := range []string{ansiAltEnter, ansiAltLeave, ansiClear} {
		if strings.Contains(plain.String(), seq) {
			t.Fatalf("did not expect %q when altScreen=false", seq)
		}
	}
}

func TestMenuDoesNotDoublePrintPrintedError(t *testing.T) {
	var out bytes.Buffer
	reader := bufio.NewReader(strings.NewReader("1\n\n0\n"))
	dispatch := func(choice string) (bool, error) {
		if choice == "1" {
			fmt.Fprintln(&out, "error: [validation_error] boom")
			return true, &exitError{code: exitBusinessErr, err: errors.New("[validation_error] boom"), printed: true}
		}
		return false, nil
	}
	if err := runInteractiveMenuWithOpts(context.Background(), reader, &out, false, false, dispatch); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := strings.Count(out.String(), "error: [validation_error] boom"); got != 1 {
		t.Fatalf("expected error printed exactly once, got %d:\n%s", got, out.String())
	}
}

func TestMenuCoreUpdateDefaultsToLatest(t *testing.T) {
	var calls []string
	var out bytes.Buffer
	reader := bufio.NewReader(strings.NewReader("7\n2\n\n0\n"))
	dispatch := menuActionWithRunnersOpts(context.Background(), reader, &out, false, false, func(args ...string) error {
		calls = append(calls, strings.Join(args, " "))
		return nil
	}, func(...string) error { return nil })
	if err := runInteractiveMenuWithOpts(context.Background(), reader, &out, false, false, dispatch); err != nil {
		t.Fatalf("unexpected menu error: %v", err)
	}
	if len(calls) != 1 || calls[0] != "core update" {
		t.Fatalf("expected menu core update to invoke 'core update' (defaulting to latest), got %v", calls)
	}
}

func TestMenuUninstallExitsOnSuccessAndStaysOnCancelOrFailure(t *testing.T) {
	// 1. Cancel stays in menu.
	var cancelOut bytes.Buffer
	cancelReader := bufio.NewReader(strings.NewReader("99\nn\n0\n"))
	cancelDispatch := menuActionWithRunnersOpts(context.Background(), cancelReader, &cancelOut, false, false, func(args ...string) error {
		t.Fatalf("uninstall should not run on cancel, got %v", args)
		return nil
	}, func(...string) error { return nil })
	if err := runInteractiveMenuWithOpts(context.Background(), cancelReader, &cancelOut, false, false, cancelDispatch); err != nil {
		t.Fatalf("cancel menu error: %v", err)
	}

	// 2. Failure stays in menu (reads Enter and subsequent '0').
	var failOut bytes.Buffer
	failCalls := 0
	failReader := bufio.NewReader(strings.NewReader("99\ny\n\n0\n"))
	failDispatch := menuActionWithRunnersOpts(context.Background(), failReader, &failOut, false, false, func(args ...string) error {
		failCalls++
		fmt.Fprintln(&failOut, "error: permission denied")
		return &exitError{code: exitBusinessErr, err: errors.New("permission denied"), printed: true}
	}, func(...string) error { return nil })
	if err := runInteractiveMenuWithOpts(context.Background(), failReader, &failOut, false, false, failDispatch); err != nil {
		t.Fatalf("fail menu error: %v", err)
	}
	if failCalls != 1 {
		t.Fatalf("expected 1 uninstall call on failure, got %d", failCalls)
	}
	if !strings.Contains(failOut.String(), "Press Enter to continue...") {
		t.Fatalf("expected menu to pause and stay open on failure, got:\n%s", failOut.String())
	}

	// 3. Success exits menu immediately without requiring '0'.
	var okOut bytes.Buffer
	okCalls := 0
	okReader := bufio.NewReader(strings.NewReader("99\ny\n"))
	okDispatch := menuActionWithRunnersOpts(context.Background(), okReader, &okOut, false, false, func(args ...string) error {
		okCalls++
		if strings.Join(args, " ") != "uninstall --yes" {
			t.Fatalf("unexpected uninstall args: %v", args)
		}
		fmt.Fprintln(&okOut, "m-ui uninstalled.")
		return nil
	}, func(...string) error { return nil })
	if err := runInteractiveMenuWithOpts(context.Background(), okReader, &okOut, false, false, okDispatch); err != nil {
		t.Fatalf("success uninstall menu error: %v", err)
	}
	if okCalls != 1 {
		t.Fatalf("expected 1 uninstall call, got %d", okCalls)
	}
	if strings.Contains(okOut.String(), "Press Enter to continue...") {
		t.Fatalf("expected immediate exit after successful uninstall, got:\n%s", okOut.String())
	}
}

func TestMenuCoreRestartRoutingENAndZHAndSingleError(t *testing.T) {
	// EN: 7 -> 3 invokes core restart and prints single error on failure.
	var enOut bytes.Buffer
	var calls []string
	enState := newMenuLangState("")
	enReader := bufio.NewReader(strings.NewReader("7\n3\n\n0\n"))
	enDispatch := menuActionWithLang(context.Background(), enReader, &enOut, false, false, enState, func(args ...string) error {
		calls = append(calls, strings.Join(args, " "))
		fmt.Fprintln(&enOut, "error: [mihomo_unavailable] unreachable")
		return &exitError{code: exitBusinessErr, err: errors.New("unreachable"), printed: true}
	}, func(...string) error { return nil })
	if err := runInteractiveMenuWithLang(context.Background(), enReader, &enOut, false, false, enState, enDispatch); err != nil {
		t.Fatalf("EN menu error: %v", err)
	}
	if len(calls) != 1 || calls[0] != "core restart" {
		t.Fatalf("expected 'core restart' call, got %v", calls)
	}
	if !strings.Contains(enOut.String(), "3  Restart Core") {
		t.Fatalf("expected '3  Restart Core' in EN menu:\n%s", enOut.String())
	}
	if got := strings.Count(enOut.String(), "error: [mihomo_unavailable] unreachable"); got != 1 {
		t.Fatalf("expected error printed once, got %d:\n%s", got, enOut.String())
	}

	// ZH: 7 -> 3 displays Chinese label.
	var zhOut bytes.Buffer
	zhState := newMenuLangState("")
	_ = zhState.set(menuLangZH)
	zhReader := bufio.NewReader(strings.NewReader("7\n3\n\n0\n"))
	zhDispatch := menuActionWithLang(context.Background(), zhReader, &zhOut, false, false, zhState, func(args ...string) error {
		return nil
	}, func(...string) error { return nil })
	if err := runInteractiveMenuWithLang(context.Background(), zhReader, &zhOut, false, false, zhState, zhDispatch); err != nil {
		t.Fatalf("ZH menu error: %v", err)
	}
	if !strings.Contains(zhOut.String(), "3  重启内核") {
		t.Fatalf("expected '3  重启内核' in ZH menu:\n%s", zhOut.String())
	}
}
