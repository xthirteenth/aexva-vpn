package agentcontract

import (
	"errors"
	"testing"
)

func TestCommandTransitions(t *testing.T) {
	digest := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	pending := Snapshot{State: StatePending}
	delivered, err := Apply(pending, EventReceive, Outcome{})
	if err != nil || delivered.State != StateDelivered {
		t.Fatalf("receive: %v %#v", err, delivered)
	}
	again, err := Apply(delivered, EventReceive, Outcome{})
	if err != nil || again != delivered {
		t.Fatalf("repeat receive: %v %#v", err, again)
	}
	running, err := Apply(delivered, EventStart, Outcome{})
	if err != nil || running.State != StateRunning {
		t.Fatalf("start: %v %#v", err, running)
	}
	if _, err := Apply(pending, EventStart, Outcome{}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("start from pending: %v", err)
	}
	if _, err := Apply(delivered, EventSucceed, Outcome{Digest: digest}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("succeed before running: %v", err)
	}
	succeeded, err := Apply(running, EventSucceed, Outcome{Digest: digest})
	if err != nil || succeeded.State != StateSucceeded || succeeded.Outcome.Digest != digest {
		t.Fatalf("succeed: %v %#v", err, succeeded)
	}
	same, err := Apply(succeeded, EventSucceed, Outcome{Digest: digest})
	if err != nil || same != succeeded {
		t.Fatalf("repeat succeed: %v %#v", err, same)
	}
	if _, err := Apply(succeeded, EventSucceed, Outcome{Digest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}); !errors.Is(err, ErrCommandConflict) {
		t.Fatalf("different digest: %v", err)
	}
	if _, err := Apply(succeeded, EventExpire, Outcome{}); !errors.Is(err, ErrCommandConflict) {
		t.Fatalf("expire finished: %v", err)
	}
	failed, err := Apply(running, EventFail, Outcome{ErrorCode: FailureUnsupportedType})
	if err != nil || failed.State != StateFailed {
		t.Fatalf("fail: %v %#v", err, failed)
	}
	if _, err := Apply(failed, EventFail, Outcome{ErrorCode: "other_error"}); !errors.Is(err, ErrCommandConflict) {
		t.Fatalf("different failure: %v", err)
	}
	if _, err := Apply(failed, EventSucceed, Outcome{}); !errors.Is(err, ErrCommandConflict) {
		t.Fatalf("succeed after fail: %v", err)
	}
	for _, state := range []State{StatePending, StateDelivered, StateRunning} {
		expired, err := Apply(Snapshot{State: state}, EventExpire, Outcome{})
		if err != nil || expired.State != StateExpired {
			t.Fatalf("expire %s: %v %#v", state, err, expired)
		}
	}
	if _, err := Apply(Snapshot{State: StateExpired}, EventSucceed, Outcome{}); !errors.Is(err, ErrCommandConflict) {
		t.Fatalf("late success: %v", err)
	}
	cancelled, err := Apply(delivered, EventCancel, Outcome{})
	if err != nil || cancelled.State != StateCancelled {
		t.Fatalf("cancel: %v %#v", err, cancelled)
	}
	if _, err := Apply(running, EventCancel, Outcome{}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("cancel running: %v", err)
	}
	if _, err := Apply(pending, EventSucceed, Outcome{ErrorCode: "nope"}); !errors.Is(err, ErrValidation) {
		t.Fatalf("success with error code: %v", err)
	}
	if Selectable(StateSucceeded) || !Selectable(StateRunning) || Selectable(StateExpired) {
		t.Fatal("selectable")
	}
	expired, err := Apply(running, EventExpire, Outcome{})
	if err != nil || expired.State != StateExpired {
		t.Fatalf("expire running: %v %#v", err, expired)
	}
	certainty, err := CertaintyOf(expired.State)
	if err != nil || certainty != CertaintyUncertain {
		t.Fatalf("certainty: %v %s", err, certainty)
	}
	if _, err := Apply(expired, EventSucceed, Outcome{Digest: digest}); !errors.Is(err, ErrCommandConflict) {
		t.Fatalf("late success after expiry: %v", err)
	}
	if certainty, err = CertaintyOf(expired.State); err != nil || certainty != CertaintyUncertain {
		t.Fatalf("expiry stayed uncertain: %v %s", err, certainty)
	}
	command := Command{ID: "33333333-3333-4333-8333-333333333333", State: StatePending}
	offered, err := OfferForPoll(command)
	if err != nil || offered.ID != command.ID || offered.State != StatePending {
		t.Fatalf("poll: %v %#v", err, offered)
	}
	repeatedPoll, err := OfferForPoll(offered)
	if err != nil || repeatedPoll.ID != command.ID || repeatedPoll.State != StatePending {
		t.Fatalf("repeat poll: %v %#v", err, repeatedPoll)
	}
	command.State = StateDelivered
	repeated, err := OfferForPoll(command)
	if err != nil || repeated.State != StateDelivered || repeated.ID != command.ID {
		t.Fatalf("repeat delivery: %v %#v", err, repeated)
	}
	headers := CommandPollHeaders()
	if len(headers) != 1 || headers[0].Name != "Cache-Control" || headers[0].Value != "no-store" {
		t.Fatalf("cache: %#v", headers)
	}
}

func TestErrorStatuses(t *testing.T) {
	if ErrUnauthenticated.HTTPStatus() != 401 || ErrEnrollmentUsed.HTTPStatus() != 409 || ErrNodeMismatch.HTTPStatus() != 403 || ErrValidation.HTTPStatus() != 400 {
		t.Fatalf("statuses %d %d %d %d", ErrUnauthenticated.HTTPStatus(), ErrEnrollmentUsed.HTTPStatus(), ErrNodeMismatch.HTTPStatus(), ErrValidation.HTTPStatus())
	}
}
