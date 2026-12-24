package updater

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const DefaultCheckTimeout = 5 * time.Second

type ComponentUpdateStatus struct {
	Current         string `json:"current"`
	Latest          string `json:"latest"`
	UpdateAvailable bool   `json:"update_available"`
	Command         string `json:"command,omitempty"`
	Error           string `json:"error,omitempty"`
}

type UpdatesReport struct {
	CheckedAt    int64                 `json:"checked_at"`
	CoreWritable bool                  `json:"core_writable"`
	MUI          ComponentUpdateStatus `json:"mui"`
	Mihomo       ComponentUpdateStatus `json:"mihomo"`
}

type semver struct {
	major int
	minor int
	patch int
	pre   string
}

func parseSemver(raw string) (semver, bool) {
	v := strings.TrimSpace(raw)
	if v == "" || strings.EqualFold(v, "dev") {
		return semver{}, false
	}
	v = strings.TrimPrefix(v, "v")
	if idx := strings.IndexByte(v, '+'); idx >= 0 {
		v = v[:idx]
	}
	pre := ""
	if idx := strings.IndexByte(v, '-'); idx >= 0 {
		pre = v[idx+1:]
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return semver{}, false
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	pat, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || maj < 0 || min < 0 || pat < 0 {
		return semver{}, false
	}
	return semver{major: maj, minor: min, patch: pat, pre: pre}, true
}

func CompareVersions(current, latest string) (updateAvailable bool, comparable bool) {
	cur, ok1 := parseSemver(current)
	lat, ok2 := parseSemver(latest)
	if !ok1 || !ok2 {
		return false, false
	}
	if lat.major != cur.major {
		return lat.major > cur.major, true
	}
	if lat.minor != cur.minor {
		return lat.minor > cur.minor, true
	}
	if lat.patch != cur.patch {
		return lat.patch > cur.patch, true
	}
	if cur.pre == lat.pre {
		return false, true
	}
	if lat.pre == "" {
		return true, true
	}
	if cur.pre == "" {
		return false, true
	}
	return lat.pre > cur.pre, true
}

func CheckUpdates(ctx context.Context, client *Client, muiCurrent, mihomoCurrent string, now time.Time) UpdatesReport {
	if client == nil {
		client = NewClient()
	}
	return UpdatesReport{
		CheckedAt: now.Unix(),
		MUI:       checkComponent(ctx, client, DefaultMUIRepo, muiCurrent, "sudo m-ui update --version %s"),
		Mihomo:    checkComponent(ctx, client, DefaultMihomoRepo, mihomoCurrent, "sudo m-ui core update --version %s"),
	}
}

func checkComponent(ctx context.Context, client *Client, repo, current, cmdFmt string) ComponentUpdateStatus {
	st := ComponentUpdateStatus{
		Current: strings.TrimSpace(current),
	}
	if st.Current == "" {
		st.Current = "unknown"
	}

	reqCtx, cancel := context.WithTimeout(ctx, DefaultCheckTimeout)
	defer cancel()

	rel, err := client.FetchRelease(reqCtx, repo, "latest")
	if err != nil {
		st.Error = shortCheckError(err)
		return st
	}

	tag, err := NormalizeVersion(rel.TagName)
	if err != nil || tag == "latest" {
		st.Error = "invalid release tag from upstream"
		return st
	}
	st.Latest = tag

	newer, comparable := CompareVersions(st.Current, tag)
	if comparable && newer {
		st.UpdateAvailable = true
		st.Command = fmt.Sprintf(cmdFmt, tag)
	}
	return st
}

func shortCheckError(err error) string {
	msg := strings.TrimSpace(err.Error())
	if len(msg) > 120 {
		msg = msg[:120] + "..."
	}
	return msg
}
