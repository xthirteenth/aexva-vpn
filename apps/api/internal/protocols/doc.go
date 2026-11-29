// Package protocols is the in-process registry of VPN protocol adapters.
//
// An adapter declares which protocol it implements and which operations it
// can perform. Register keeps a private copy of that descriptor. Later
// lookups and operation calls use the copy. A second registration of the
// same adapter id is refused, as is a capability the adapter does not
// implement.
//
// This package does not start processes, install engines, or open the network.
// A concrete adapter, including WireGuard, registers itself from the process
// assembly when that adapter exists.
package protocols
