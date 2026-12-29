// dsvert-mpc: Ring63 MPC + PSI CLI for dsVert
//
// Pure Ring63 fixed-point arithmetic, Beaver triples, DCF wide spline,
// and EC-DH PSI.
//
// Usage:
//   dsvert-mpc <command> < input.json > output.json

package main

import (
	"os"
	"runtime"
	"syscall"
)

type ErrorOutput struct {
	Error string `json:"error"`
}

func outputError(msg string) {
	writeCommandOutput(ErrorOutput{Error: msg})
}

func output(v interface{}) {
	writeCommandOutput(v)
}

func main() {
	// An explicit GOMAXPROCS can exceed the container/affinity allowance.
	// Read Go's default separately and respect a smaller requested budget.
	requested := runtime.GOMAXPROCS(0)
	runtime.SetDefaultGOMAXPROCS()
	runtime.GOMAXPROCS(nativeBudget(runtime.GOMAXPROCS(0), requested))
	_ = syscall.Setpriority(syscall.PRIO_PROCESS, 0, 10)
	defer func() {
		if failure := recover(); failure != nil {
			outputError(commandFailureMessage(failure))
			os.Exit(1)
		}
	}()
	if len(os.Args) < 2 {
		mpcFatalError("usage: dsvert-mpc command")
	}
	if os.Args[1] == "clear-cross-incident" {
		if len(os.Args) != 5 {
			mpcFatalError("usage: dsvert-mpc clear-cross-incident SERVICE_FOLDER PEER_PUBLIC_KEY REASON")
		}
		if err := clearCrossIncident(os.Args[2], os.Args[3], os.Args[4]); err != nil {
			mpcFatalError(err.Error())
		}
		output(map[string]bool{"cleared": true})
		return
	}
	if os.Args[1] == "session-worker" {
		if err := serveSessionWorker(); err != nil {
			mpcFatalError(err.Error())
		}
		return
	}
	dispatchCommand(os.Args[1])
}

func nativeBudget(available, requested int) int {
	return max(1, min(2, min(available/2, requested)))
}

func dispatchCommand(cmd string) {
	switch cmd {
	case "service-key":
		handleServiceKey()
	case "trust":
		handleTrust()
	case "federation":
		handleFederation()
	case "alignment":
		handleAlignment()
	case "cross":
		handleCross()
	case "chain":
		handleChain()
	case "runtime-capabilities":
		handleRuntimeCapabilities()
	default:
		mpcFatalError("This computation requires the new dsVert core")
	}
}
