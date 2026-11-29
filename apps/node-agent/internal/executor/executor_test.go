package executor

import (
	"context"
	"testing"
)

func TestUnsupported(t *testing.T) {
	result, err := Unsupported{}.Execute(context.Background(), Command{ID: "1", Type: "wireguard.install"})
	if err != nil || result.Outcome != "failed" || result.ErrorCode != UnsupportedType {
		t.Fatalf("result: %v %#v", err, result)
	}
}
