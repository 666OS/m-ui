package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

func isInteractiveTTY() bool {
	inInfo, err := os.Stdin.Stat()
	if err != nil || inInfo.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	outInfo, err := os.Stdout.Stat()
	if err != nil || outInfo.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	return true
}

func newMenuCmd(opts *cliOpts, stdout, stderr io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "menu",
		Short: "Launch the interactive terminal shortcut menu",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			reader := bufio.NewReader(os.Stdin)
			useColor := shouldUseColor(stdout)
			langState := newMenuLangState(defaultMenuLangPath())
			return runInteractiveMenuWithLang(cmd.Context(), reader, stdout, useColor, shouldUseAltScreen(stdout), langState, defaultMenuActionWithLang(cmd.Context(), opts, reader, stdout, stderr, useColor, langState))
		},
	}
}

const (
	ansiReset    = "\033[0m"
	ansiBold     = "\033[1m"
	ansiDim      = "\033[2m"
	ansiRed      = "\033[31m"
	ansiIndigo   = "\033[38;5;69m"
	ansiAltEnter = "\033[?1049h"
	ansiAltLeave = "\033[?1049l"
	ansiClear    = "\033[H\033[2J"
	menuRule     = "  ────────────────────────────────"
)

var errExitMenu = errors.New("exit menu")

type menuFlash string

func (f menuFlash) Error() string {
	return string(f)
}

type menuItem struct {
	key    string
	label  string
	danger bool
}

func shouldUseColor(out io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := out.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func shouldUseAltScreen(out io.Writer) bool {
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := out.(*os.File)
	if !ok {
		return false
	}
	outInfo, err := f.Stat()
	if err != nil || outInfo.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	inInfo, err := os.Stdin.Stat()
	return err == nil && inInfo.Mode()&os.ModeCharDevice != 0
}

func formatMenuVersion(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" || v == "dev" {
		return "dev"
	}
	if strings.HasPrefix(v, "v") || strings.HasPrefix(v, "V") {
		return "v" + strings.TrimLeft(v, "vV")
	}
	return "v" + v
}

func paint(s, code string, useColor bool) string {
	if !useColor {
		return s
	}
	return code + s + ansiReset
}

func printMenu(w io.Writer, useColor bool) {
	printMenuWithOpts(w, useColor, false, "")
}

func printMenuWithOpts(w io.Writer, useColor, altScreen bool, flash string) {
	printMenuWithLang(w, useColor, altScreen, flash, menuLangEN)
}

func printMenuWithLang(w io.Writer, useColor, altScreen bool, flash string, lang menuLang) {
	mc := menuCopyFor(lang)
	banner := strings.Join([]string{
		"  ███╗   ███╗      ██╗   ██╗██╗",
		"  ████╗ ████║      ██║   ██║██║",
		"  ██╔████╔██║█████╗██║   ██║██║",
		"  ██║╚██╔╝██║╚════╝██║   ██║██║",
		"  ██║ ╚═╝ ██║      ╚██████╔╝██║",
		"  ╚═╝     ╚═╝       ╚═════╝ ╚═╝",
	}, "\n")
	if altScreen {
		fmt.Fprint(w, ansiClear)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, paint(banner, ansiIndigo, useColor))
	fmt.Fprintln(w, paint("  "+mc.subtitle+" · "+formatMenuVersion(Version), ansiDim, useColor))
	fmt.Fprintln(w, paint(menuRule, ansiDim, useColor))
	fmt.Fprintln(w)
	fmt.Fprintln(w, "  "+paint(mc.groupService, ansiBold, useColor))
	fmt.Fprintf(w, "  %s  %s\n", paint("1", ansiIndigo, useColor), mc.serviceStatus)
	fmt.Fprintf(w, "  %s  %s\n", paint("2", ansiIndigo, useColor), mc.serviceControl)
	fmt.Fprintf(w, "  %s  %s\n", paint("3", ansiIndigo, useColor), mc.viewLogs)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "  "+paint(mc.groupAccess, ansiBold, useColor))
	fmt.Fprintf(w, "  %s  %s\n", paint("4", ansiIndigo, useColor), mc.accessPaths)
	fmt.Fprintf(w, "  %s  %s\n", paint("5", ansiIndigo, useColor), mc.resetPassword)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "  "+paint(mc.groupSystem, ansiBold, useColor))
	fmt.Fprintf(w, "  %s  %s\n", paint("6", ansiIndigo, useColor), mc.updateMUI)
	fmt.Fprintf(w, "  %s  %s\n", paint("7", ansiIndigo, useColor), mc.manageCore)
	fmt.Fprintf(w, "  %s  %s\n", paint("8", ansiIndigo, useColor), mc.doctorCheck)
	fmt.Fprintf(w, "  %s  %s\n", paint("9", ansiIndigo, useColor), mc.langSwitch)
	fmt.Fprintln(w)
	fmt.Fprintf(w, "  %s %s\n", paint("99", ansiIndigo, useColor), paint(mc.uninstall, ansiRed, useColor))
	fmt.Fprintf(w, "  0  %s\n", mc.exit)
	fmt.Fprintln(w)
	if flash != "" {
		fmt.Fprintln(w, "  "+paint(flash, ansiDim, useColor))
		fmt.Fprintln(w)
	}
	fmt.Fprint(w, "  "+mc.selectMain)
}

func renderSubmenu(w io.Writer, title string, items []menuItem, useColor bool) {
	renderSubmenuWithOpts(w, title, items, useColor, false, "")
}

func renderSubmenuWithOpts(w io.Writer, title string, items []menuItem, useColor, altScreen bool, flash string) {
	renderSubmenuWithLang(w, title, items, useColor, altScreen, flash, menuLangEN)
}

func renderSubmenuWithLang(w io.Writer, title string, items []menuItem, useColor, altScreen bool, flash string, lang menuLang) {
	mc := menuCopyFor(lang)
	if altScreen {
		fmt.Fprint(w, ansiClear)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "  "+paint(title, ansiBold, useColor))
	fmt.Fprintln(w, paint(menuRule, ansiDim, useColor))
	fmt.Fprintln(w)
	for _, it := range items {
		label := it.label
		if it.danger {
			label = paint(label, ansiRed, useColor)
		}
		fmt.Fprintf(w, "  %s  %s\n", paint(it.key, ansiIndigo, useColor), label)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "  0  %s\n", mc.back)
	fmt.Fprintln(w)
	if flash != "" {
		fmt.Fprintln(w, "  "+paint(flash, ansiDim, useColor))
		fmt.Fprintln(w)
	}
	fmt.Fprint(w, "  "+mc.selectSub)
}

func prepareActionScreen(out io.Writer, title string, useColor, altScreen bool) {
	if !altScreen {
		return
	}
	fmt.Fprint(out, ansiClear)
	fmt.Fprintln(out)
	fmt.Fprintln(out, "  "+paint(title, ansiBold, useColor))
	fmt.Fprintln(out, paint(menuRule, ansiDim, useColor))
	fmt.Fprintln(out)
}

func readMenuChoice(reader *bufio.Reader, out io.Writer) (string, bool, error) {
	line, err := reader.ReadString('\n')
	if err != nil && len(strings.TrimSpace(line)) == 0 {
		if errors.Is(err, io.EOF) {
			fmt.Fprintln(out)
			return "", true, nil
		}
		return "", false, err
	}
	return strings.TrimSpace(line), false, nil
}

func confirmMenuAction(reader *bufio.Reader, out io.Writer, label string) bool {
	fmt.Fprintf(out, "  %s [y/N] › ", label)
	ans, eof, err := readMenuChoice(reader, out)
	if eof || err != nil {
		return false
	}
	return strings.EqualFold(ans, "y") || strings.EqualFold(ans, "yes")
}

func runSubmenu(
	ctx context.Context,
	reader *bufio.Reader,
	out io.Writer,
	title string,
	items []menuItem,
	useColor bool,
	altScreen bool,
	onSelect func(choice string) (bool, error),
) (bool, error) {
	return runSubmenuWithLang(ctx, reader, out, title, items, useColor, altScreen, menuLangEN, onSelect)
}

func runSubmenuWithLang(
	ctx context.Context,
	reader *bufio.Reader,
	out io.Writer,
	title string,
	items []menuItem,
	useColor bool,
	altScreen bool,
	lang menuLang,
	onSelect func(choice string) (bool, error),
) (bool, error) {
	mc := menuCopyFor(lang)
	valid := make(map[string]struct{}, len(items))
	for _, it := range items {
		valid[it.key] = struct{}{}
	}
	var flash string
	for {
		if ctx.Err() != nil {
			return false, nil
		}
		renderSubmenuWithLang(out, title, items, useColor, altScreen, flash, lang)
		flash = ""
		choice, eof, err := readMenuChoice(reader, out)
		if err != nil {
			return false, err
		}
		if eof || choice == "0" || choice == "q" || choice == "exit" {
			return false, nil
		}
		if _, ok := valid[choice]; !ok {
			flash = fmt.Sprintf(mc.invalidSub, choice)
			continue
		}
		return onSelect(choice)
	}
}

func runInteractiveMenu(ctx context.Context, reader *bufio.Reader, out io.Writer, dispatch func(choice string) (bool, error)) error {
	return runInteractiveMenuWithOpts(ctx, reader, out, shouldUseColor(out), shouldUseAltScreen(out), dispatch)
}

func runInteractiveMenuWithOpts(
	ctx context.Context,
	reader *bufio.Reader,
	out io.Writer,
	useColor bool,
	altScreen bool,
	dispatch func(choice string) (bool, error),
) error {
	return runInteractiveMenuWithLang(ctx, reader, out, useColor, altScreen, newMenuLangState(""), dispatch)
}

func runInteractiveMenuWithLang(
	ctx context.Context,
	reader *bufio.Reader,
	out io.Writer,
	useColor bool,
	altScreen bool,
	langState *menuLangState,
	dispatch func(choice string) (bool, error),
) error {
	if altScreen {
		fmt.Fprint(out, ansiAltEnter)
		defer fmt.Fprint(out, ansiAltLeave)
	}
	var flash string
	for {
		if ctx.Err() != nil {
			return nil
		}
		mc := langState.copy()
		printMenuWithLang(out, useColor, altScreen, flash, langState.get())
		flash = ""
		choice, eof, err := readMenuChoice(reader, out)
		if err != nil {
			return err
		}
		if eof || choice == "0" || choice == "q" || choice == "exit" {
			return nil
		}
		if choice == "9" {
			lang := langState.get()
			mc := menuCopyFor(lang)
			items := make([]menuItem, 0, len(menuLangOptions))
			for i, opt := range menuLangOptions {
				label := opt.label
				if opt.code == lang {
					label += mc.langCurrentSuffix
				}
				items = append(items, menuItem{key: strconv.Itoa(i + 1), label: label})
			}
			_, err := runSubmenuWithLang(ctx, reader, out, mc.langSwitch, items, useColor, altScreen, lang, func(sub string) (bool, error) {
				idx, convErr := strconv.Atoi(sub)
				if convErr != nil || idx < 1 || idx > len(menuLangOptions) {
					return false, nil
				}
				if saveErr := langState.set(menuLangOptions[idx-1].code); saveErr != nil {
					return false, menuFlash(fmt.Sprintf(langState.copy().langSaveFailedFmt, saveErr))
				}
				return false, nil
			})
			if err != nil {
				var msg menuFlash
				if errors.As(err, &msg) {
					flash = string(msg)
					continue
				}
				return err
			}
			continue
		}
		switch choice {
		case "1", "2", "3", "4", "5", "6", "7", "8", "99":
			pause, err := dispatch(choice)
			if err != nil {
				if errors.Is(err, errExitMenu) {
					return nil
				}
				var msg menuFlash
				if errors.As(err, &msg) {
					flash = string(msg)
					continue
				}
				if pause {
					var ee *exitError
					if !errors.As(err, &ee) || !ee.printed {
						fmt.Fprintf(out, "error: %v\n", err)
					}
				} else {
					flash = fmt.Sprintf("error: %v", err)
					continue
				}
			}
			if !pause {
				continue
			}
			fmt.Fprint(out, langState.copy().pressEnter)
			if _, err := reader.ReadString('\n'); err != nil {
				fmt.Fprintln(out)
				return nil
			}
		default:
			flash = fmt.Sprintf(mc.invalidMain, choice)
		}
	}
}

func defaultMenuAction(ctx context.Context, opts *cliOpts, reader *bufio.Reader, stdout, stderr io.Writer, useColor bool) func(choice string) (bool, error) {
	return defaultMenuActionWithLang(ctx, opts, reader, stdout, stderr, useColor, newMenuLangState(""))
}

func defaultMenuActionWithLang(ctx context.Context, opts *cliOpts, reader *bufio.Reader, stdout, stderr io.Writer, useColor bool, langState *menuLangState) func(choice string) (bool, error) {
	runSelf := func(args ...string) error {
		cmd := newRootCmdWithIO(stdout, stderr)
		full := []string{"--data-dir", opts.dataDir, "--socket-dir", opts.socketDir, "--listen", opts.listen}
		if opts.mihomoBinSet {
			full = append(full, "--mihomo-bin", opts.mihomoBin)
		}
		full = append(full, args...)
		cmd.SetArgs(full)
		return cmd.ExecuteContext(ctx)
	}
	return menuActionWithLang(ctx, reader, stdout, useColor, shouldUseAltScreen(stdout), langState, runSelf, func(args ...string) error {
		c := exec.CommandContext(ctx, "journalctl", args...)
		c.Stdout = stdout
		c.Stderr = stderr
		return c.Run()
	})
}

func menuActionWithRunners(
	ctx context.Context,
	reader *bufio.Reader,
	stdout io.Writer,
	useColor bool,
	runSelf func(args ...string) error,
	runJournalctl func(args ...string) error,
) func(choice string) (bool, error) {
	return menuActionWithRunnersOpts(ctx, reader, stdout, useColor, false, runSelf, runJournalctl)
}

func menuActionWithRunnersOpts(
	ctx context.Context,
	reader *bufio.Reader,
	stdout io.Writer,
	useColor bool,
	altScreen bool,
	runSelf func(args ...string) error,
	runJournalctl func(args ...string) error,
) func(choice string) (bool, error) {
	return menuActionWithLang(ctx, reader, stdout, useColor, altScreen, newMenuLangState(""), runSelf, runJournalctl)
}

func menuActionWithLang(
	ctx context.Context,
	reader *bufio.Reader,
	stdout io.Writer,
	useColor bool,
	altScreen bool,
	langState *menuLangState,
	runSelf func(args ...string) error,
	runJournalctl func(args ...string) error,
) func(choice string) (bool, error) {
	return func(choice string) (bool, error) {
		lang := langState.get()
		mc := menuCopyFor(lang)
		serviceItems := []menuItem{
			{key: "1", label: mc.svcStart},
			{key: "2", label: mc.svcStop, danger: true},
			{key: "3", label: mc.svcRestart},
		}
		logsItems := []menuItem{
			{key: "1", label: mc.logsLast50},
			{key: "2", label: mc.logsFollowLive},
		}
		pathsItems := []menuItem{
			{key: "1", label: mc.pathsShow},
			{key: "2", label: mc.pathsRotateWeb, danger: true},
			{key: "3", label: mc.pathsRotateSub, danger: true},
		}
		coreItems := []menuItem{
			{key: "1", label: mc.coreStatus},
			{key: "2", label: mc.coreUpdate},
			{key: "3", label: mc.coreRestart},
		}
		switch choice {
		case "1":
			prepareActionScreen(stdout, mc.serviceStatus, useColor, altScreen)
			_ = runSelf("status")
			return true, runSelf("paths", "show")
		case "2":
			return runSubmenuWithLang(ctx, reader, stdout, mc.subServiceTitle, serviceItems, useColor, altScreen, lang, func(sub string) (bool, error) {
				switch sub {
				case "1":
					prepareActionScreen(stdout, mc.actStartSvc, useColor, altScreen)
					return true, runSelf("start")
				case "2":
					if !confirmMenuAction(reader, stdout, mc.confirmStop) {
						return false, menuFlash(mc.cancelled)
					}
					prepareActionScreen(stdout, mc.actStopSvc, useColor, altScreen)
					return true, runSelf("stop")
				case "3":
					prepareActionScreen(stdout, mc.actRestartSvc, useColor, altScreen)
					return true, runSelf("restart")
				default:
					return false, nil
				}
			})
		case "3":
			return runSubmenuWithLang(ctx, reader, stdout, mc.subLogsTitle, logsItems, useColor, altScreen, lang, func(sub string) (bool, error) {
				switch sub {
				case "1":
					prepareActionScreen(stdout, mc.actViewLogs, useColor, altScreen)
					return true, runJournalctl("-u", systemdUnitName, "-n", "50", "--no-pager")
				case "2":
					prepareActionScreen(stdout, mc.actFollowLogs, useColor, altScreen)
					return true, runJournalctl("-u", systemdUnitName, "-f")
				default:
					return false, nil
				}
			})
		case "4":
			return runSubmenuWithLang(ctx, reader, stdout, mc.subPathsTitle, pathsItems, useColor, altScreen, lang, func(sub string) (bool, error) {
				switch sub {
				case "1":
					prepareActionScreen(stdout, mc.actPathsShow, useColor, altScreen)
					return true, runSelf("paths", "show")
				case "2":
					if !confirmMenuAction(reader, stdout, mc.confirmRotateWeb) {
						return false, menuFlash(mc.cancelled)
					}
					prepareActionScreen(stdout, mc.actRotateWeb, useColor, altScreen)
					return true, runSelf("paths", "set", "--rotate-web")
				case "3":
					if !confirmMenuAction(reader, stdout, mc.confirmRotateSub) {
						return false, menuFlash(mc.cancelled)
					}
					prepareActionScreen(stdout, mc.actRotateSub, useColor, altScreen)
					return true, runSelf("paths", "set", "--rotate-sub")
				default:
					return false, nil
				}
			})
		case "5":
			if !confirmMenuAction(reader, stdout, mc.confirmResetPw) {
				return false, menuFlash(mc.cancelled)
			}
			prepareActionScreen(stdout, mc.actResetPw, useColor, altScreen)
			return true, runSelf("reset-admin")
		case "6":
			prepareActionScreen(stdout, mc.actUpdateMUI, useColor, altScreen)
			return true, runSelf("update")
		case "7":
			return runSubmenuWithLang(ctx, reader, stdout, mc.subCoreTitle, coreItems, useColor, altScreen, lang, func(sub string) (bool, error) {
				switch sub {
				case "1":
					prepareActionScreen(stdout, mc.actCoreStat, useColor, altScreen)
					return true, runSelf("core", "status")
				case "2":
					prepareActionScreen(stdout, mc.actCoreUpd, useColor, altScreen)
					return true, runSelf("core", "update")
				case "3":
					prepareActionScreen(stdout, mc.actCoreRest, useColor, altScreen)
					return true, runSelf("core", "restart")
				default:
					return false, nil
				}
			})
		case "8":
			prepareActionScreen(stdout, mc.actDoctor, useColor, altScreen)
			return true, runSelf("doctor")
		case "99":
			if !confirmMenuAction(reader, stdout, mc.confirmUninstall) {
				return false, menuFlash(mc.cancelled)
			}
			prepareActionScreen(stdout, mc.actUninstall, useColor, altScreen)
			if err := runSelf("uninstall", "--yes"); err != nil {
				return true, err
			}
			return false, errExitMenu
		default:
			return false, nil
		}
	}
}
