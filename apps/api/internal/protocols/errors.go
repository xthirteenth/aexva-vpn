package protocols

import "errors"

var (
	// ErrAlreadyRegistered is returned when an adapter id is already present.
	// The earlier adapter stays registered.
	ErrAlreadyRegistered = errors.New("protocols: adapter already registered")

	// ErrNotRegistered is returned when the adapter id is absent.
	ErrNotRegistered = errors.New("protocols: adapter not registered")

	// ErrInvalidAdapter is returned when an adapter identity, engine range,
	// or capability declaration cannot be registered.
	ErrInvalidAdapter = errors.New("protocols: invalid adapter")

	// ErrUnsupported is returned when an operation is outside the adapter's
	// declared capabilities.
	ErrUnsupported = errors.New("protocols: capability unsupported")

	// ErrIncompatibleEngine is returned when an engine version is outside
	// the range declared by an adapter.
	ErrIncompatibleEngine = errors.New("protocols: engine version incompatible")
)
