// Package admincli is the operator console for nodes and the node agent.
// It calls the existing services and does not open an HTTP listener.
package admincli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/aexva/vpn/apps/api/internal/agent"
	"github.com/aexva/vpn/apps/api/internal/agentcontract"
	"github.com/aexva/vpn/apps/api/internal/nodes"
	"github.com/aexva/vpn/apps/api/internal/platform/crypto"
)

const (
	agentOnlineFor = 90 * time.Second
	defaultLimit   = 20
	statusLimit    = 5
	maxLimit       = 100

	enrollmentWarning = "предупреждение: токен показывается один раз, повторно получить его нельзя"
)

const usageText = `aexva-admin nodes list
aexva-admin nodes show <id>
aexva-admin nodes enroll <id>
aexva-admin nodes status <id>
aexva-admin nodes commands <id> [-limit n]
aexva-admin naive ensure <node-id> <access-name> -generation n
aexva-admin naive revoke <node-id> <access-name> -generation n

DATABASE_URL выбирает PostgreSQL. naive ensure читает AEXVA_NAIVE_PASSWORD и DATA_ENCRYPTION_KEY.
Пароль в терминал не выводится. -limit от 1 до 100, по умолчанию 20.
`

// App runs one administrative command.
type App struct {
	Nodes  *nodes.Service
	Agent  *agent.Service
	Now    func() time.Time
	Keys   func() (crypto.Root, error)
	Stdout io.Writer
}

// Run executes args, which do not include the program name.
func (a *App) Run(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(a.stdout(), usageText)
		if len(args) == 0 {
			return errors.New("command required")
		}
		return nil
	}
	switch args[0] {
	case "nodes":
		return a.nodes(ctx, args[1:])
	case "naive":
		return a.naive(ctx, args[1:])
	default:
		fmt.Fprint(a.stdout(), usageText)
		return errors.New("unknown command")
	}
}

func (a *App) nodes(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("nodes requires list, show, enroll, status, or commands")
	}
	switch args[0] {
	case "list":
		if err := parseFlags("nodes list", args[1:], nil); err != nil {
			return err
		}
		return a.listNodes(ctx)
	case "show":
		id, err := oneID("nodes show", args[1:])
		if err != nil {
			return err
		}
		return a.showNode(ctx, id)
	case "enroll":
		id, err := oneID("nodes enroll", args[1:])
		if err != nil {
			return err
		}
		return a.enroll(ctx, id)
	case "status":
		id, err := oneID("nodes status", args[1:])
		if err != nil {
			return err
		}
		return a.status(ctx, id)
	case "commands":
		fs := flag.NewFlagSet("nodes commands", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		limit := fs.Int("limit", defaultLimit, "number of commands")
		if err := fs.Parse(reorderFlags(args[1:])); err != nil {
			return a.finishFlag(plainFlagError(err))
		}
		if fs.NArg() != 1 {
			return errors.New("nodes commands requires a node id")
		}
		if *limit < 1 || *limit > maxLimit {
			return errors.New("limit must be from 1 to 100")
		}
		return a.commands(ctx, fs.Arg(0), *limit)
	default:
		return errors.New("nodes requires list, show, enroll, status, or commands")
	}
}

func (a *App) naive(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("naive requires ensure or revoke")
	}
	switch args[0] {
	case "ensure":
		nodeID, access, generation, err := naiveArgs("naive ensure", args[1:])
		if err != nil {
			return a.finishFlag(err)
		}
		return a.ensure(ctx, nodeID, access, generation)
	case "revoke":
		nodeID, access, generation, err := naiveArgs("naive revoke", args[1:])
		if err != nil {
			return a.finishFlag(err)
		}
		return a.revoke(ctx, nodeID, access, generation)
	default:
		return errors.New("naive requires ensure or revoke")
	}
}

func (a *App) listNodes(ctx context.Context) error {
	listed, err := a.Nodes.ListNodes(ctx)
	if err != nil {
		return err
	}
	if len(listed) == 0 {
		fmt.Fprintln(a.stdout(), "nodes: none")
		return nil
	}
	for _, node := range listed {
		fmt.Fprintf(a.stdout(), "id=%s code=%s name=%s country=%s admin=%s availability=%s\n",
			node.ID, node.Code, node.Name, node.CountryCode, node.AdminStatus, node.Availability)
	}
	return nil
}

func (a *App) showNode(ctx context.Context, id string) error {
	node, err := a.node(ctx, id)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.stdout(), "id=%s\ncode=%s\nname=%s\ncountry=%s\nregion=%s\ncity=%s\nadmin=%s\navailability=%s\naddresses=%s\n",
		node.ID, node.Code, node.Name, node.CountryCode, dash(node.Region), dash(node.City), node.AdminStatus, node.Availability, addresses(node))
	return nil
}

func (a *App) enroll(ctx context.Context, id string) error {
	node, err := a.node(ctx, id)
	if err != nil {
		return err
	}
	issued, err := a.Agent.IssueEnrollment(ctx, node.ID, 0)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.stdout(), enrollmentWarning)
	fmt.Fprintf(a.stdout(), "token=%s\nexpires_at=%s\n", issued.Token, issued.ExpiresAt.UTC().Format(time.RFC3339))
	return nil
}

func (a *App) status(ctx context.Context, id string) error {
	node, err := a.node(ctx, id)
	if err != nil {
		return err
	}
	report, received, err := a.Agent.Report(ctx, node.ID)
	agentState := "UNKNOWN"
	heartbeat := "-"
	version := "-"
	switch {
	case errors.Is(err, agentcontract.ErrValidation):
	case err != nil:
		return err
	default:
		heartbeat = received.UTC().Format(time.RFC3339)
		version = report.AgentVersion
		age := a.now().Sub(received)
		if age <= agentOnlineFor {
			agentState = "ONLINE"
		} else {
			agentState = "OFFLINE"
		}
	}
	credential, err := a.Agent.CredentialStatus(ctx, node.ID)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.stdout(), "agent=%s\nheartbeat_at=%s\nagent_version=%s\ncredential=%s\nnaive=UNKNOWN\n",
		agentState, heartbeat, version, credential)
	records, err := a.Agent.CommandHistory(ctx, node.ID, statusLimit)
	if err != nil {
		return err
	}
	if len(records) == 0 {
		fmt.Fprintln(a.stdout(), "recent_commands=none")
		return nil
	}
	fmt.Fprintln(a.stdout(), "recent_commands:")
	for _, record := range records {
		fmt.Fprintln(a.stdout(), formatRecord(record))
	}
	return nil
}

func (a *App) commands(ctx context.Context, id string, limit int) error {
	node, err := a.node(ctx, id)
	if err != nil {
		return err
	}
	records, err := a.Agent.CommandHistory(ctx, node.ID, limit)
	if err != nil {
		return err
	}
	if len(records) == 0 {
		fmt.Fprintln(a.stdout(), "commands: none")
		return nil
	}
	for _, record := range records {
		fmt.Fprintln(a.stdout(), formatRecord(record))
	}
	return nil
}

func (a *App) ensure(ctx context.Context, nodeID, access string, generation int64) error {
	password, ok := os.LookupEnv("AEXVA_NAIVE_PASSWORD")
	if !ok || password == "" {
		return errors.New("AEXVA_NAIVE_PASSWORD is required")
	}
	node, err := a.node(ctx, nodeID)
	if err != nil {
		return err
	}
	keys, err := a.keys()
	if err != nil {
		return err
	}
	command, err := a.Agent.ScheduleNaiveEnsure(ctx, keys, node.ID, access, password, generation, time.Time{})
	if err != nil {
		return err
	}
	writeScheduled(a.stdout(), command.ID, node.ID, access, generation, string(command.State))
	return nil
}

func (a *App) revoke(ctx context.Context, nodeID, access string, generation int64) error {
	node, err := a.node(ctx, nodeID)
	if err != nil {
		return err
	}
	command, err := a.Agent.ScheduleNaiveRevoke(ctx, node.ID, access, generation, time.Time{})
	if err != nil {
		return err
	}
	writeScheduled(a.stdout(), command.ID, node.ID, access, generation, string(command.State))
	return nil
}

func (a *App) node(ctx context.Context, id string) (nodes.Node, error) {
	node, err := a.Nodes.GetNode(ctx, strings.TrimSpace(id))
	if err != nil {
		return nodes.Node{}, err
	}
	return node, nil
}

func writeScheduled(w io.Writer, commandID, nodeID, access string, generation int64, state string) {
	fmt.Fprintf(w, "command_id=%s\nnode_id=%s\naccess=%s\ngeneration=%d\nstate=%s\n",
		commandID, nodeID, access, generation, state)
}

func formatRecord(record agent.CommandRecord) string {
	return fmt.Sprintf("id=%s type=%s state=%s error=%s digest=%s deadline=%s updated=%s",
		record.ID, record.Type, record.State, dash(record.ErrorCode), dash(record.Digest),
		record.Deadline.UTC().Format(time.RFC3339), record.UpdatedAt.UTC().Format(time.RFC3339))
}

func naiveArgs(name string, args []string) (string, string, int64, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	generation := fs.Int64("generation", 0, "access generation")
	if err := fs.Parse(reorderFlags(args)); err != nil {
		return "", "", 0, plainFlagError(err)
	}
	if fs.NArg() != 2 || *generation < 1 {
		return "", "", 0, errors.New(name + " requires a node id, an access name, and a positive -generation")
	}
	return fs.Arg(0), fs.Arg(1), *generation, nil
}

func oneID(name string, args []string) (string, error) {
	var id string
	err := parseFlags(name, args, func(fs *flag.FlagSet) error {
		if fs.NArg() != 1 {
			return errors.New(name + " requires a node id")
		}
		id = fs.Arg(0)
		return nil
	})
	return id, err
}

func parseFlags(name string, args []string, check func(*flag.FlagSet) error) error {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if check != nil {
		return check(fs)
	}
	if fs.NArg() != 0 {
		return errors.New(name + " takes no arguments")
	}
	return nil
}

func reorderFlags(args []string) []string {
	var flags, positionals []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flags = append(flags, arg)
			if !strings.Contains(arg, "=") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") && args[i+1] != "--" {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positionals = append(positionals, arg)
	}
	return append(flags, positionals...)
}

func plainFlagError(err error) error {
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return err
	}
	return errors.New("invalid flag")
}

func (a *App) finishFlag(err error) error {
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(a.stdout(), usageText)
		return nil
	}
	return err
}

func addresses(node nodes.Node) string {
	if len(node.Addresses) == 0 {
		return "-"
	}
	values := make([]string, 0, len(node.Addresses))
	for _, address := range node.Addresses {
		values = append(values, address.Address)
	}
	return strings.Join(values, ",")
}

func dash(value string) string {
	if strings.TrimSpace(value) == "" {
		return "-"
	}
	return value
}

func (a *App) now() time.Time {
	if a.Now != nil {
		return a.Now().UTC()
	}
	return time.Now().UTC()
}

func (a *App) keys() (crypto.Root, error) {
	if a.Keys != nil {
		return a.Keys()
	}
	return crypto.FromEnv()
}

func (a *App) stdout() io.Writer {
	if a.Stdout != nil {
		return a.Stdout
	}
	return os.Stdout
}
