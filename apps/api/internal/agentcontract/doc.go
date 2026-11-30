// Package agentcontract is the message contract between the backend and a
// node agent.
//
// The agent opens the connection. This package does not listen, enroll a
// node, store a credential, or apply a heartbeat. It checks message shape,
// one-time enrollment rules, credential presentation, and command transitions.
// A concrete agent and the HTTP handlers come later.
package agentcontract
