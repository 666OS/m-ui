package main

import (
	"os"
	"path/filepath"
	"strings"
)

type menuLang string

const (
	menuLangEN menuLang = "en"
	menuLangZH menuLang = "zh"
)

type menuLangOption struct {
	code  menuLang
	label string
}

var menuLangOptions = []menuLangOption{
	{code: menuLangEN, label: "English"},
	{code: menuLangZH, label: "简体中文"},
}

type menuCopy struct {
	subtitle          string
	groupService      string
	serviceStatus     string
	serviceControl    string
	viewLogs          string
	groupAccess       string
	accessPaths       string
	resetPassword     string
	groupSystem       string
	updateMUI         string
	manageCore        string
	doctorCheck       string
	uninstall         string
	langSwitch        string
	langCurrentSuffix string
	exit              string
	back              string
	selectMain        string
	selectSub         string
	pressEnter        string
	cancelled         string
	invalidMain       string
	invalidSub        string
	langSaveFailedFmt string

	subServiceTitle string
	svcStart        string
	svcStop         string
	svcRestart      string
	actStartSvc     string
	actStopSvc      string
	actRestartSvc   string
	confirmStop     string

	subLogsTitle   string
	logsLast50     string
	logsFollowLive string
	actViewLogs    string
	actFollowLogs  string

	subPathsTitle    string
	pathsShow        string
	pathsRotateWeb   string
	pathsRotateSub   string
	actPathsShow     string
	actRotateWeb     string
	actRotateSub     string
	confirmRotateWeb string
	confirmRotateSub string

	confirmResetPw string
	actResetPw     string
	actUpdateMUI   string

	subCoreTitle string
	coreStatus   string
	coreUpdate   string
	coreRestart  string
	actCoreStat  string
	actCoreUpd   string
	actCoreRest  string

	actDoctor        string
	actUninstall     string
	confirmUninstall string
}

var menuCopyEN = menuCopy{
	subtitle:          "Mihomo Control Panel",
	groupService:      "Service",
	serviceStatus:     "Service Status",
	serviceControl:    "Start / Stop / Restart",
	viewLogs:          "View Logs",
	groupAccess:       "Access & Security",
	accessPaths:       "Access Paths (Show / Rotate)",
	resetPassword:     "Reset Admin Password",
	groupSystem:       "System",
	updateMUI:         "Update m-ui",
	manageCore:        "Manage Mihomo Core",
	doctorCheck:       "Doctor Check",
	uninstall:         "Uninstall",
	langSwitch:        "Language",
	langCurrentSuffix: " (current)",
	exit:              "Exit",
	back:              "Back",
	selectMain:        "Select › ",
	selectSub:         "Select › ",
	pressEnter:        "\nPress Enter to continue...",
	cancelled:         "Cancelled.",
	invalidMain:       "Invalid selection %q.",
	invalidSub:        "Invalid selection %q.",
	langSaveFailedFmt: "Language switched (preference not saved: %v).",

	subServiceTitle: "Service Control",
	svcStart:        "Start",
	svcStop:         "Stop",
	svcRestart:      "Restart",
	actStartSvc:     "Start Service",
	actStopSvc:      "Stop Service",
	actRestartSvc:   "Restart Service",
	confirmStop:     "Stop m-ui service?",

	subLogsTitle:   "View Logs",
	logsLast50:     "Last 50 Lines",
	logsFollowLive: "Follow Live",
	actViewLogs:    "View Logs",
	actFollowLogs:  "Follow Live Logs",

	subPathsTitle:    "Access Paths",
	pathsShow:        "Show Paths",
	pathsRotateWeb:   "Rotate Web Path",
	pathsRotateSub:   "Rotate Sub Path",
	actPathsShow:     "Access Paths",
	actRotateWeb:     "Rotate Web Path",
	actRotateSub:     "Rotate Sub Path",
	confirmRotateWeb: "Rotate web path? Existing bookmarks will stop working.",
	confirmRotateSub: "Rotate sub path? Existing subscription URLs will stop working.",

	confirmResetPw: "Reset admin password offline now?",
	actResetPw:     "Reset Admin Password",
	actUpdateMUI:   "Update m-ui",

	subCoreTitle: "Mihomo Core",
	coreStatus:   "Core Status",
	coreUpdate:   "Update Core",
	coreRestart:  "Restart Core",
	actCoreStat:  "Core Status",
	actCoreUpd:   "Update Core",
	actCoreRest:  "Restart Core",

	actDoctor:        "Doctor Check",
	actUninstall:     "Uninstall m-ui",
	confirmUninstall: "Uninstall m-ui (data preserved)?",
}

var menuCopyZH = menuCopy{
	subtitle:          "Mihomo 控制面板",
	groupService:      "服务",
	serviceStatus:     "服务状态",
	serviceControl:    "启动 / 停止 / 重启",
	viewLogs:          "查看日志",
	groupAccess:       "访问与安全",
	accessPaths:       "访问路径（查看 / 轮换）",
	resetPassword:     "重置管理员密码",
	groupSystem:       "系统",
	updateMUI:         "更新 m-ui",
	manageCore:        "管理 Mihomo 内核",
	doctorCheck:       "健康诊断",
	uninstall:         "卸载",
	langSwitch:        "语言",
	langCurrentSuffix: "（当前）",
	exit:              "退出",
	back:              "返回",
	selectMain:        "请选择 › ",
	selectSub:         "请选择 › ",
	pressEnter:        "\n按 Enter 返回...",
	cancelled:         "已取消。",
	invalidMain:       "无效选择 %q。",
	invalidSub:        "无效选择 %q。",
	langSaveFailedFmt: "已切换语言（偏好未能保存：%v）。",

	subServiceTitle: "服务控制",
	svcStart:        "启动",
	svcStop:         "停止",
	svcRestart:      "重启",
	actStartSvc:     "启动服务",
	actStopSvc:      "停止服务",
	actRestartSvc:   "重启服务",
	confirmStop:     "确认停止 m-ui 服务？",

	subLogsTitle:   "查看日志",
	logsLast50:     "最近 50 行",
	logsFollowLive: "实时跟踪",
	actViewLogs:    "查看日志",
	actFollowLogs:  "实时跟踪日志",

	subPathsTitle:    "访问路径",
	pathsShow:        "查看路径",
	pathsRotateWeb:   "轮换面板路径",
	pathsRotateSub:   "轮换订阅路径",
	actPathsShow:     "访问路径",
	actRotateWeb:     "轮换面板路径",
	actRotateSub:     "轮换订阅路径",
	confirmRotateWeb: "轮换面板路径？原有书签将失效。",
	confirmRotateSub: "轮换订阅路径？原有订阅链接将失效。",

	confirmResetPw: "确认立即离线重置管理员密码？",
	actResetPw:     "重置管理员密码",
	actUpdateMUI:   "更新 m-ui",

	subCoreTitle: "Mihomo 内核",
	coreStatus:   "内核状态",
	coreUpdate:   "更新内核",
	coreRestart:  "重启内核",
	actCoreStat:  "内核状态",
	actCoreUpd:   "更新内核",
	actCoreRest:  "重启内核",

	actDoctor:        "健康诊断",
	actUninstall:     "卸载 m-ui",
	confirmUninstall: "确认卸载 m-ui（保留数据）？",
}

func menuCopyFor(lang menuLang) menuCopy {
	if lang == menuLangZH {
		return menuCopyZH
	}
	return menuCopyEN
}

func defaultMenuLangPath() string {
	dir, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(dir) == "" {
		return ""
	}
	return filepath.Join(dir, "m-ui", "menu-lang")
}

func parseMenuLang(raw string) menuLang {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(menuLangZH):
		return menuLangZH
	default:
		return menuLangEN
	}
}

func loadMenuLang(path string) menuLang {
	if strings.TrimSpace(path) == "" {
		return menuLangEN
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return menuLangEN
	}
	return parseMenuLang(string(data))
}

func saveMenuLang(path string, lang menuLang) error {
	if strings.TrimSpace(path) == "" {
		return os.ErrInvalid
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(string(lang)+"\n"), 0o600)
}

type menuLangState struct {
	path string
	lang menuLang
}

func newMenuLangState(path string) *menuLangState {
	return &menuLangState{
		path: path,
		lang: loadMenuLang(path),
	}
}

func (s *menuLangState) get() menuLang {
	if s == nil {
		return menuLangEN
	}
	return s.lang
}

func (s *menuLangState) copy() menuCopy {
	return menuCopyFor(s.get())
}

func (s *menuLangState) set(lang menuLang) error {
	if s == nil {
		return nil
	}
	s.lang = parseMenuLang(string(lang))
	if s.path == "" {
		return nil
	}
	return saveMenuLang(s.path, s.lang)
}

func (s *menuLangState) toggle() (menuLang, error) {
	if s == nil {
		return menuLangEN, nil
	}
	next := menuLangZH
	if s.lang == menuLangZH {
		next = menuLangEN
	}
	err := s.set(next)
	return s.lang, err
}
