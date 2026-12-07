package naive

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/aexva/vpn/apps/node-agent/internal/executor"
)

type siteConfig struct {
	Email       string `json:"email"`
	Domain      string `json:"domain"`
	Port        int    `json:"port"`
	FakeSiteDir string `json:"fake_site_dir"`
	ProbeMode   string `json:"probe_mode"`
	ProbeSecret string `json:"probe_secret"`
	LogFile     string `json:"log_file"`
}

type fileConfig struct {
	siteConfig
	AccessDir    string `json:"access_dir"`
	Caddyfile    string `json:"caddyfile"`
	Binary       string `json:"binary"`
	Systemctl    string `json:"systemctl"`
	Unit         string `json:"unit"`
	ServiceUser  string `json:"service_user"`
	ServiceGroup string `json:"service_group"`
}

func (s siteConfig) validate() error {
	if !tokenText.MatchString(s.Email) || !strings.Contains(s.Email, "@") || strings.Contains(s.Email, "..") {
		return errCommand
	}
	if !hostText.MatchString(s.Domain) || s.Port < 1 || s.Port > 65535 {
		return errCommand
	}
	if !absPath(s.FakeSiteDir) || !absPath(s.LogFile) {
		return errCommand
	}
	switch s.ProbeMode {
	case "off", "bare":
		if s.ProbeSecret != "" {
			return errCommand
		}
	case "secret":
		if !userPass.MatchString(s.ProbeSecret) {
			return errCommand
		}
	default:
		return errCommand
	}
	return nil
}

var (
	tokenText = regexp.MustCompile(`^[A-Za-z0-9._@~+-]{3,128}$`)
	hostText  = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
	unitText  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:@._-]{0,63}$`)
)

func absPath(path string) bool {
	clean := filepath.Clean(path)
	return path == clean && filepath.IsAbs(path) && !strings.ContainsAny(path, "\r\n")
}

func loadFileConfig(path string) (fileConfig, error) {
	if err := privateFile(path); err != nil {
		return fileConfig{}, err
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return fileConfig{}, err
	}
	var cfg fileConfig
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return fileConfig{}, errCommand
	}
	if err := cfg.validate(); err != nil {
		return fileConfig{}, err
	}
	if !absPath(cfg.AccessDir) || !absPath(cfg.Caddyfile) || !absPath(cfg.Binary) || !absPath(cfg.Systemctl) || !unitText.MatchString(cfg.Unit) {
		return fileConfig{}, errCommand
	}
	if cfg.ServiceUser != "" && !unitText.MatchString(cfg.ServiceUser) {
		return fileConfig{}, errCommand
	}
	if cfg.ServiceGroup != "" && !unitText.MatchString(cfg.ServiceGroup) {
		return fileConfig{}, errCommand
	}
	return cfg, nil
}

func privateFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("naive config is not private")
	}
	return nil
}

func prepareDir(path string, mode os.FileMode) error {
	if !absPath(path) {
		return errCommand
	}
	if err := os.MkdirAll(path, mode); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errSymlink
	}
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	info, err = os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm() != mode {
		return fmt.Errorf("directory %s mode is %o", filepath.Base(path), info.Mode().Perm())
	}
	return nil
}

type account struct {
	Username   string `json:"username"`
	Password   string `json:"password,omitempty"`
	Generation int64  `json:"generation"`
	Revoked    bool   `json:"revoked"`
	CommandID  string `json:"command_id"`
}

func (a account) active() bool { return !a.Revoked }

type publicBody struct {
	Username   string `json:"username"`
	Generation int64  `json:"generation"`
}

func decodePublic(payload []byte, reconcile bool) (publicBody, error) {
	if len(payload) == 0 {
		payload = []byte("{}")
	}
	var body publicBody
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		return publicBody{}, errCommand
	}
	if reconcile {
		if body.Username != "" || body.Generation != 0 {
			return publicBody{}, errCommand
		}
		return body, nil
	}
	if !userName.MatchString(body.Username) || body.Generation < 1 || body.Generation > 1<<62 {
		return publicBody{}, errCommand
	}
	return body, nil
}

func ids(uid, gid string) (int, int, error) {
	if uid == "" && gid == "" {
		return -1, -1, nil
	}
	u, err := lookupUser(uid)
	if err != nil {
		return -1, -1, err
	}
	g, err := lookupGroup(gid)
	if err != nil {
		return -1, -1, err
	}
	userID, err := strconv.Atoi(u)
	if err != nil {
		return -1, -1, err
	}
	groupID, err := strconv.Atoi(g)
	if err != nil {
		return -1, -1, err
	}
	return userID, groupID, nil
}

func commandSecret(command executor.Command, username string, key Key) (string, error) {
	plain, err := openSecret(key, command, username)
	if err != nil {
		return "", err
	}
	defer wipe(plain)
	if bytes.Contains(command.PublicPayload, plain) || !userPass.MatchString(string(plain)) {
		wipe(plain)
		return "", errCommand
	}
	return string(plain), nil
}
