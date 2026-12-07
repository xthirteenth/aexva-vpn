package naive

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Render follows the caddy-forwardproxy-naive rules used by the panel template:
// forward_proxy is ordered first, each credential is its own basic_auth line,
// and an empty user list still has one unreachable placeholder.
func render(site siteConfig, users []account) ([]byte, error) {
	if err := site.validate(); err != nil {
		return nil, err
	}
	sort.Slice(users, func(i, j int) bool { return users[i].Username < users[j].Username })
	var auth strings.Builder
	if len(users) == 0 {
		var raw [20]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, err
		}
		token := hex.EncodeToString(raw[:])
		fmt.Fprintf(&auth, "    basic_auth _placeholder_%s _disabled_%s\n", token[:16], token[16:])
	} else {
		for _, user := range users {
			if !userName.MatchString(user.Username) || !userPass.MatchString(user.Password) {
				return nil, errCommand
			}
			fmt.Fprintf(&auth, "    basic_auth %s %s\n", user.Username, user.Password)
		}
	}
	probe := ""
	switch site.ProbeMode {
	case "off":
	case "bare":
		probe = "\n    probe_resistance"
	case "secret":
		probe = "\n    probe_resistance " + site.ProbeSecret
	default:
		return nil, errCommand
	}
	body := fmt.Sprintf(`{
  order forward_proxy first
  servers {
    protocols h1 h2
  }
  email %s
  admin off
  log {
    output stderr
    format console
    level ERROR
  }
}

:80 {
  redir https://{host}{uri} permanent
}

:%d, %s {
  tls %s
  log {
    output file %s {
      roll_size 50mb
      roll_keep_for 720h
    }
    format json
  }

  forward_proxy {
%s    hide_ip
    hide_via%s
  }

  file_server {
    root %s
  }
}
`, site.Email, site.Port, site.Domain, site.Email, site.LogFile, auth.String(), probe, site.FakeSiteDir)
	if !bytes.Contains([]byte(body), []byte("order forward_proxy first")) || !bytes.Contains([]byte(body), []byte("hide_ip")) {
		return nil, errCaddy
	}
	return []byte(body), nil
}

var authLine = regexp.MustCompile(`^    basic_auth (\S+) (\S+)$`)

func parseAccounts(body []byte) (map[string]string, bool, error) {
	users := map[string]string{}
	placeholder := false
	for _, line := range strings.Split(string(body), "\n") {
		match := authLine.FindStringSubmatch(line)
		if match == nil {
			if strings.Contains(line, "basic_auth") {
				return nil, false, errCaddy
			}
			continue
		}
		name, pass := match[1], match[2]
		if strings.HasPrefix(name, "_placeholder_") {
			placeholder = true
			continue
		}
		if _, ok := users[name]; ok {
			return nil, false, errCaddy
		}
		users[name] = pass
	}
	if placeholder && len(users) > 0 {
		return nil, false, errCaddy
	}
	return users, placeholder, nil
}

func sameAccounts(body []byte, users []account) bool {
	parsed, placeholder, err := parseAccounts(body)
	if err != nil {
		return false
	}
	if len(users) == 0 {
		return placeholder && len(parsed) == 0
	}
	if placeholder || len(parsed) != len(users) {
		return false
	}
	for _, user := range users {
		got, ok := parsed[user.Username]
		if !ok || len(got) != len(user.Password) || subtleCompare(got, user.Password) != 1 {
			return false
		}
	}
	return true
}

func sameNames(body []byte, users []account) bool {
	parsed, placeholder, err := parseAccounts(body)
	if err != nil {
		return false
	}
	if len(users) == 0 {
		return placeholder && len(parsed) == 0
	}
	if placeholder || len(parsed) != len(users) {
		return false
	}
	for _, user := range users {
		if _, ok := parsed[user.Username]; !ok {
			return false
		}
	}
	return true
}

func fileDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}
