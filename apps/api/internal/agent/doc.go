// Package agent is the backend HTTP API used by a node agent.
// It stores enrollment tokens and credentials as SHA-256 hashes, accepts
// heartbeats, and applies command transitions from agentcontract.
// It does not change a node's administrative status or catalog availability.
package agent
