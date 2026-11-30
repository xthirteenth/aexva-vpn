package executor

import (
	"context"
	"testing"
	"time"
)

func TestUnsupported(t *testing.T) {
	command := Command{ID: "1", NodeID: "node", Type: "catalog.sync", Deadline: time.Unix(1, 0), State: "running"}
	result, err := Unsupported{}.Execute(context.Background(), command)
	if err != nil || result.Outcome != "failed" || result.ErrorCode != UnsupportedType {
		t.Fatalf("result: %v %#v", err, result)
	}
	seen, err := Unsupported{}.Reconcile(context.Background(), command)
	if err != nil || seen.Status != EffectUnknown || seen.Result != (Result{}) {
		t.Fatalf("reconcile authorized a retry: %v %#v", err, seen)
	}
	unknown, err := Unsupported{}.Reconcile(context.Background(), Command{})
	if err != nil || unknown.Status != EffectUnknown {
		t.Fatalf("empty command: %v %#v", err, unknown)
	}
	var embedded struct{ Unsupported }
	inherited, err := embedded.Reconcile(context.Background(), command)
	if err != nil || inherited.Status != EffectUnknown {
		t.Fatalf("embedded reconcile: %v %#v", err, inherited)
	}
	handler := Unsupported{}
	if handler.Reachable(context.Background()) {
		t.Fatal("unsupported executor reported reachable")
	}
}
