package agentcontract

// State is the backend's record of one command. The agent does not invent a
// parallel status. A repeat of the same command id returns the current state
// and does not apply the command again.
type State string

const (
	StatePending   State = "pending"
	StateDelivered State = "delivered"
	StateRunning   State = "running"
	StateSucceeded State = "succeeded"
	StateFailed    State = "failed"
	StateExpired   State = "expired"
	StateCancelled State = "cancelled"
)

// Event is one step reported by the agent or taken by the backend clock.
type Event string

const (
	EventReceive Event = "receive"
	EventStart   Event = "start"
	EventSucceed Event = "succeed"
	EventFail    Event = "fail"
	EventExpire  Event = "expire"
	EventCancel  Event = "cancel"
)

// Outcome is the recorded terminal detail. Digest is a lowercase SHA-256 hex
// string when the agent has one, and empty when it does not. A failure has an
// error code and no digest.
type Outcome struct {
	ErrorCode string
	Digest    string
}

// Snapshot is the backend row a transition reads and replaces.
type Snapshot struct {
	State   State
	Outcome Outcome
}

// Certainty is what the backend may claim about the effect of a command.
// Expired is uncertain: the deadline passed, and that is not proof the agent
// left the effect undone. A later handler repeats the intended effect under a
// new command id and must tolerate the effect already being present.
type Certainty string

const (
	CertaintyOpen      Certainty = "open"
	CertaintySucceeded Certainty = "succeeded"
	CertaintyFailed    Certainty = "failed"
	CertaintyWithdrawn Certainty = "withdrawn"
	CertaintyUncertain Certainty = "uncertain"
)

// CertaintyOf reports the effect claim for a state. StateExpired is always
// uncertain, including when the previous state was running.
func CertaintyOf(state State) (Certainty, error) {
	switch state {
	case StatePending, StateDelivered, StateRunning:
		return CertaintyOpen, nil
	case StateSucceeded:
		return CertaintySucceeded, nil
	case StateFailed:
		return CertaintyFailed, nil
	case StateCancelled:
		return CertaintyWithdrawn, nil
	case StateExpired:
		return CertaintyUncertain, nil
	default:
		return "", ErrValidation
	}
}

// Selectable reports whether a poll may hand this command to the agent.
// Terminal commands stay on the backend until the agent asks about that id.
func Selectable(state State) bool {
	switch state {
	case StatePending, StateDelivered, StateRunning:
		return true
	default:
		return false
	}
}

// OfferForPoll returns the same command. A poll does not confirm receipt and
// does not create another command id. Pending, delivered, and running commands
// may be offered again.
func OfferForPoll(command Command) (Command, error) {
	if !uuidOK(command.ID) || !Selectable(command.State) {
		return Command{}, ErrValidation
	}
	return command, nil
}

// Apply moves a command. A repeated event that does not change the stored
// result returns the same snapshot. A repeated event with a different result
// is a conflict and leaves the snapshot unchanged for the caller to keep.
func Apply(current Snapshot, event Event, incoming Outcome) (Snapshot, error) {
	if !knownState(current.State) {
		return Snapshot{}, ErrValidation
	}
	if err := validateEvent(event, incoming); err != nil {
		return Snapshot{}, err
	}
	switch event {
	case EventReceive:
		if current.State == StatePending {
			return Snapshot{State: StateDelivered}, nil
		}
		return current, nil
	case EventStart:
		switch current.State {
		case StateDelivered:
			return Snapshot{State: StateRunning}, nil
		case StatePending:
			return Snapshot{}, ErrInvalidTransition
		default:
			return current, nil
		}
	case EventSucceed:
		return finish(current, StateSucceeded, incoming)
	case EventFail:
		return finish(current, StateFailed, incoming)
	case EventExpire:
		switch current.State {
		case StatePending, StateDelivered, StateRunning:
			return Snapshot{State: StateExpired}, nil
		case StateExpired:
			return current, nil
		default:
			return Snapshot{}, ErrCommandConflict
		}
	case EventCancel:
		switch current.State {
		case StatePending, StateDelivered:
			return Snapshot{State: StateCancelled}, nil
		case StateCancelled:
			return current, nil
		case StateRunning:
			return Snapshot{}, ErrInvalidTransition
		default:
			return Snapshot{}, ErrCommandConflict
		}
	default:
		return Snapshot{}, ErrValidation
	}
}

func finish(current Snapshot, next State, incoming Outcome) (Snapshot, error) {
	if current.State == next {
		if current.Outcome != incoming {
			return Snapshot{}, ErrCommandConflict
		}
		return current, nil
	}
	switch current.State {
	case StateRunning:
		return Snapshot{State: next, Outcome: incoming}, nil
	case StatePending, StateDelivered:
		return Snapshot{}, ErrInvalidTransition
	default:
		return Snapshot{}, ErrCommandConflict
	}
}

func validateEvent(event Event, incoming Outcome) error {
	switch event {
	case EventReceive, EventStart, EventExpire, EventCancel:
		if incoming != (Outcome{}) {
			return ErrValidation
		}
		return nil
	case EventSucceed:
		if incoming.ErrorCode != "" || !validDigest(incoming.Digest) {
			return ErrValidation
		}
		return nil
	case EventFail:
		if incoming.Digest != "" || !token(incoming.ErrorCode) {
			return ErrValidation
		}
		return nil
	default:
		return ErrValidation
	}
}

func knownState(state State) bool {
	switch state {
	case StatePending, StateDelivered, StateRunning, StateSucceeded, StateFailed, StateExpired, StateCancelled:
		return true
	default:
		return false
	}
}

func validDigest(value string) bool {
	if value == "" {
		return true
	}
	if len(value) != 64 {
		return false
	}
	for _, r := range value {
		switch {
		case r >= '0' && r <= '9':
		case r >= 'a' && r <= 'f':
		default:
			return false
		}
	}
	return true
}
