package admincli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/aexva/vpn/apps/api/internal/agent"
	"github.com/aexva/vpn/apps/api/internal/agentcontract"
	"github.com/aexva/vpn/apps/api/internal/nodes"
)

func TestRejectedFlagDoesNotEchoASecret(t *testing.T) {
	var out bytes.Buffer
	app := &App{Stdout: &out}
	const password = "NaiveHorseBattery"
	err := app.Run(context.Background(), []string{"naive", "ensure", "node", "alice", "-password", password, "-generation", "1"})
	if err == nil || strings.Contains(err.Error(), password) || strings.Contains(out.String(), password) {
		t.Fatal(err, out.String())
	}
}

func TestHelpDoesNotNeedADatabase(t *testing.T) {
	var out bytes.Buffer
	app := &App{Stdout: &out}
	if err := app.Run(context.Background(), []string{"help"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "nodes list") || !strings.Contains(out.String(), "AEXVA_NAIVE_PASSWORD") {
		t.Fatal(out.String())
	}
	out.Reset()
	err := app.Run(context.Background(), nil)
	if err == nil || err.Error() != "command required" || !strings.Contains(out.String(), "naive ensure") {
		t.Fatal(err, out.String())
	}
}

func TestNodesListAndShow(t *testing.T) {
	app, out, _ := testApp(t)
	node := newNode(t, "jp-cli-list")
	ctx := context.Background()
	if err := app.Run(ctx, []string{"nodes", "list"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "code="+node.Code) || !strings.Contains(out.String(), "id="+node.ID) {
		t.Fatal(out.String())
	}
	out.Reset()
	if err := app.Run(ctx, []string{"nodes", "show", node.ID}); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, part := range []string{"id=" + node.ID, "code=" + node.Code, "city=Tokyo", "addresses=" + node.Code + ".example", "admin=enabled"} {
		if !strings.Contains(text, part) {
			t.Fatalf("missing %s in %s", part, text)
		}
	}
}

func TestAgentPresence(t *testing.T) {
	app, out, agents := testApp(t)
	ctx := context.Background()
	unknown := newNode(t, "jp-cli-unknown")
	if err := app.Run(ctx, []string{"nodes", "status", unknown.ID}); err != nil {
		t.Fatal(err)
	}
	unknownText := out.String()
	for _, part := range []string{"agent=UNKNOWN\n", "credential=none\n", "naive=UNKNOWN\n", "heartbeat_at=-\n", "agent_version=-\n"} {
		if !strings.Contains(unknownText, part) {
			t.Fatalf("missing %q in %s", part, unknownText)
		}
	}
	online := enrollAndBeat(t, agents, newNode(t, "jp-cli-online"))
	_, received, err := agents.Report(ctx, online.ID)
	if err != nil {
		t.Fatal(err)
	}
	app.Now = func() time.Time { return received.Add(agentOnlineFor) }
	out.Reset()
	if err := app.Run(ctx, []string{"nodes", "status", online.ID}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "agent=ONLINE\n") || !strings.Contains(out.String(), "agent_version=1.2.3\n") || !strings.Contains(out.String(), "credential=active\n") || !strings.Contains(out.String(), "naive=UNKNOWN\n") {
		t.Fatal(out.String())
	}
	app.Now = func() time.Time { return received.Add(agentOnlineFor + time.Second) }
	out.Reset()
	if err := app.Run(ctx, []string{"nodes", "status", online.ID}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "agent=OFFLINE\n") || !strings.Contains(out.String(), "agent_version=1.2.3\n") {
		t.Fatal(out.String())
	}
}

func TestEnrollmentIsShownOnce(t *testing.T) {
	app, out, agents := testApp(t)
	node := newNode(t, "jp-cli-enroll")
	ctx := context.Background()
	if err := app.Run(ctx, []string{"nodes", "enroll", node.ID}); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if !strings.Contains(text, enrollmentWarning) {
		t.Fatal(text)
	}
	token := field(t, text, "token")
	if strings.Count(text, token) != 1 {
		t.Fatal("token repeated")
	}
	out.Reset()
	if err := app.Run(ctx, []string{"nodes", "status", node.ID}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), token) {
		t.Fatal("status printed the enrollment token")
	}
	if _, err := agents.Enroll(ctx, agentcontract.EnrollmentRequest{NodeID: node.ID, Token: token}); err != nil {
		t.Fatal(err)
	}
}

func TestCommandHistoryAndReadOnly(t *testing.T) {
	app, out, agents := testApp(t)
	node := newNode(t, "jp-cli-commands")
	ctx := context.Background()
	for generation := int64(1); generation <= 3; generation++ {
		if _, err := agents.ScheduleNaiveRevoke(ctx, node.ID, "alice", generation, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	before, err := agents.CommandHistory(ctx, node.ID, 20)
	if err != nil || len(before) != 3 {
		t.Fatal(err, len(before))
	}
	newest, err := agents.CommandHistory(ctx, node.ID, 2)
	if err != nil || len(newest) != 2 {
		t.Fatal(err)
	}
	if err := app.Run(ctx, []string{"nodes", "commands", node.ID, "-limit", "2"}); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	lines := nonEmpty(text)
	if len(lines) != 2 || !strings.Contains(text, newest[0].ID) || !strings.Contains(text, newest[1].ID) || strings.Contains(text, omittedID(before, newest)) {
		t.Fatal(text)
	}
	if !strings.Contains(text, "type=naive.access.revoke") || !strings.Contains(text, "state=pending") || !strings.Contains(text, "error=-") || !strings.Contains(text, "digest=-") {
		t.Fatal(text)
	}
	if err := app.Run(ctx, []string{"nodes", "status", node.ID}); err != nil {
		t.Fatal(err)
	}
	after, err := agents.CommandHistory(ctx, node.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != len(after) || !before[0].UpdatedAt.Equal(after[0].UpdatedAt) || before[0].State != after[0].State {
		t.Fatal("viewing commands changed them")
	}
}

func TestNaiveScheduleHidesSecrets(t *testing.T) {
	app, out, _ := testApp(t)
	node := newNode(t, "jp-cli-naive")
	ctx := context.Background()
	const password = "NaiveHorseBattery"
	t.Setenv("AEXVA_NAIVE_PASSWORD", password)
	t.Setenv("DATA_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	t.Setenv("DATA_ENCRYPTION_KEY_VERSION", "1")
	t.Setenv("DATA_ENCRYPTION_KEY_PREVIOUS", "")
	t.Setenv("DATA_ENCRYPTION_KEY_PREVIOUS_VERSION", "")
	if err := app.Run(ctx, []string{"naive", "ensure", node.ID, "alice", "-generation", "4"}); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, part := range []string{"node_id=" + node.ID, "access=alice", "generation=4", "state=pending"} {
		if !strings.Contains(text, part) {
			t.Fatalf("missing %s in %s", part, text)
		}
	}
	commandID := field(t, text, "command_id")
	var nonce, ciphertext []byte
	if err := requirePool(t).QueryRow(ctx, `SELECT secret_nonce, secret_ciphertext FROM node_commands WHERE id = $1`, commandID).Scan(&nonce, &ciphertext); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{password, hex.EncodeToString(nonce), hex.EncodeToString(ciphertext), base64.StdEncoding.EncodeToString(nonce), base64.StdEncoding.EncodeToString(ciphertext)} {
		if secret != "" && strings.Contains(text, secret) {
			t.Fatal("scheduled output contains a secret")
		}
	}
	out.Reset()
	if err := app.Run(ctx, []string{"naive", "revoke", node.ID, "alice", "-generation", "5"}); err != nil {
		t.Fatal(err)
	}
	revoked := out.String()
	if strings.Contains(revoked, password) || !strings.Contains(revoked, "state=pending") || !strings.Contains(revoked, "generation=5") {
		t.Fatal(revoked)
	}
	out.Reset()
	t.Setenv("AEXVA_NAIVE_PASSWORD", "")
	err := app.Run(ctx, []string{"naive", "ensure", node.ID, "alice", "-generation", "6"})
	if err == nil || strings.Contains(err.Error(), password) || out.Len() != 0 {
		t.Fatalf("%v %s", err, out.String())
	}
	err = app.Run(ctx, []string{"naive", "ensure", node.ID, "alice", "-generation", "0"})
	if err == nil || out.Len() != 0 {
		t.Fatalf("%v %s", err, out.String())
	}
}

func enrollAndBeat(t *testing.T, agents *agent.Service, node nodes.Node) nodes.Node {
	t.Helper()
	ctx := context.Background()
	issued, err := agents.IssueEnrollment(ctx, node.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := agents.Enroll(ctx, agentcontract.EnrollmentRequest{NodeID: node.ID, Token: issued.Token})
	if err != nil {
		t.Fatal(err)
	}
	_, err = agents.Heartbeat(ctx, enrolled.Credential, agentcontract.HeartbeatRequest{
		NodeID: node.ID, ObservedAt: time.Now().UTC(), AgentVersion: "1.2.3",
		ReportedAvailability: agentcontract.ReportedReachable, Addresses: []string{node.Code + ".example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return node
}

func field(t *testing.T, text, name string) string {
	t.Helper()
	prefix := name + "="
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimPrefix(line, prefix)
		}
	}
	t.Fatalf("missing %s in %s", name, text)
	return ""
}

func nonEmpty(text string) []string {
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func omittedID(all, shown []agent.CommandRecord) string {
	shownIDs := map[string]struct{}{}
	for _, record := range shown {
		shownIDs[record.ID] = struct{}{}
	}
	for _, record := range all {
		if _, ok := shownIDs[record.ID]; !ok {
			return record.ID
		}
	}
	return ""
}
