package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

var commandInput io.Reader = os.Stdin
var commandOutput io.Writer = os.Stdout
var commandSessionActive bool

var sessionJobs = struct {
	sync.Mutex
	paths map[string]bool
}{paths: make(map[string]bool)}

// Interactive circuits share the lifetime of the authenticated local worker.
// Only public compiled circuits survive a job; input keys and shares are erased
// by handleExactGCWorker before its completion marker becomes visible.
func handleSessionExactGCStart() {
	if !commandSessionActive {
		mpcFatalError("interactive jobs require a session channel")
	}
	var input struct {
		ConfigPath string `json:"config_path"`
	}
	mpcReadInput(&input)
	if _, err := exactGCReadWorkerConfig(input.ConfigPath); err != nil {
		mpcFatalError("invalid interactive job configuration")
	}
	sessionJobs.Lock()
	if len(sessionJobs.paths) >= 16 || sessionJobs.paths[input.ConfigPath] {
		sessionJobs.Unlock()
		mpcFatalError("interactive job unavailable")
	}
	sessionJobs.paths[input.ConfigPath] = true
	sessionJobs.Unlock()
	go func(path string) {
		defer func() {
			sessionJobs.Lock()
			delete(sessionJobs.paths, path)
			sessionJobs.Unlock()
		}()
		// Operational failures are written to the private spool by the runner.
		// A panic ends the process, destroying all unfinished jobs together.
		_ = handleExactGCWorker(path)
	}(input.ConfigPath)
	mpcWriteOutput(map[string]interface{}{"started": true, "pid": os.Getpid()})
}

type commandFailure struct{ message string }

func commandExit() { panic(commandFailure{"command rejected"}) }
func commandFailureMessage(value interface{}) string {
	if failure, ok := value.(commandFailure); ok {
		return failure.message
	}
	return "internal command validation failure"
}

const sessionFrameLimit = 256 << 20
const sessionIdleTimeout = 30 * time.Minute

type sessionRequest struct {
	Command string          `json:"command"`
	Data    json.RawMessage `json:"data"`
}

// A single connection owns a worker. Frames are length checked before allocation.
// A failed command terminates the worker and discards all pending state.
func readSessionFrame(reader io.Reader) ([]byte, error) {
	var prefix [4]byte
	if _, err := io.ReadFull(reader, prefix[:]); err != nil {
		return nil, err
	}
	count := binary.BigEndian.Uint32(prefix[:])
	if count == 0 || count > sessionFrameLimit {
		return nil, fmt.Errorf("invalid session frame length")
	}
	frame := make([]byte, int(count))
	if _, err := io.ReadFull(reader, frame); err != nil {
		clear(frame)
		return nil, err
	}
	return frame, nil
}
func writeSessionFrame(writer io.Writer, frame []byte) error {
	if len(frame) == 0 || len(frame) > sessionFrameLimit {
		return fmt.Errorf("invalid response length")
	}
	var prefix [4]byte
	binary.BigEndian.PutUint32(prefix[:], uint32(len(frame)))
	if n, err := writer.Write(prefix[:]); err != nil {
		return err
	} else if n != len(prefix) {
		return io.ErrShortWrite
	}
	_, err := io.Copy(writer, bytes.NewReader(frame))
	return err
}
func executeSessionRequest(frame []byte) (response []byte, failed bool) {
	var output bytes.Buffer
	oldInput, oldOutput := commandInput, commandOutput
	oldSession := commandSessionActive
	oldBinary := commandBinaryOutput
	oldBinaryInput := commandBinaryInput
	var binaryInput interface{}
	binaryRequest := bytes.HasPrefix(frame, []byte("DSVB"))
	defer func() {
		commandInput, commandOutput = oldInput, oldOutput
		commandSessionActive = oldSession
		commandBinaryOutput = oldBinary
		commandBinaryInput = oldBinaryInput
		if failure := recover(); failure != nil {
			if binaryRequest {
				response, _ = encodeBinaryFrame(ErrorOutput{Error: commandFailureMessage(failure)})
			} else {
				response, _ = json.Marshal(ErrorOutput{Error: commandFailureMessage(failure)})
			}
			failed = true
		}
		clear(output.Bytes())
	}()
	var request sessionRequest
	if binaryRequest {
		decoded, err := decodeBinaryFrame(frame)
		if err != nil {
			mpcFatalError(err.Error())
		}
		fields, ok := decoded.(map[string]interface{})
		if !ok || len(fields) != 2 {
			mpcFatalError("invalid binary worker request")
		}
		request.Command, ok = fields["command"].(string)
		data, exists := fields["data"]
		if !ok || !exists {
			mpcFatalError("invalid binary worker request")
		}
		binaryInput = data
	} else {
		decoder := json.NewDecoder(bytes.NewReader(frame))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			mpcFatalError("invalid worker request")
		}
		var trailing interface{}
		if decoder.Decode(&trailing) != io.EOF {
			mpcFatalError("trailing worker request")
		}
	}
	if request.Command == "session-worker" || request.Command == "exact-gc-worker" {
		mpcFatalError("command unavailable on session channel")
	}
	commandInput, commandOutput = bytes.NewReader(request.Data), &output
	commandSessionActive = true
	commandBinaryOutput = binaryRequest
	commandBinaryInput = binaryInput
	dispatchCommand(request.Command)
	if output.Len() == 0 {
		mpcFatalError("missing worker response")
	}
	response = append([]byte(nil), output.Bytes()...)
	return response, false
}
func serveSessionWorker() error {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	defer func() {
		for _, job := range chainJobs {
			if job.row != nil {
				job.row.close()
			}
		}
	}()
	listener.(*net.TCPListener).SetDeadline(time.Now().Add(30 * time.Second))
	secret := make([]byte, 32)
	if _, err = rand.Read(secret); err != nil {
		return err
	}
	defer clear(secret)
	announcement, err := json.Marshal(map[string]interface{}{"port": listener.Addr().(*net.TCPAddr).Port, "token": hex.EncodeToString(secret)})
	if err != nil {
		return err
	}
	if _, err = fmt.Fprintln(os.Stdout, string(announcement)); err != nil {
		return err
	}
	clear(announcement)
	conn, err := listener.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	listener.Close()
	if err = conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	offered := make([]byte, 32)
	defer clear(offered)
	if _, err = io.ReadFull(conn, offered); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(secret, offered) != 1 {
		return fmt.Errorf("worker authentication failed")
	}
	clear(secret)
	clear(offered)
	sessionShares, err = newResidentShareStore()
	if err != nil {
		return err
	}
	defer func() { sessionShares.close(""); sessionShares = nil }()
	reader := bufio.NewReaderSize(conn, 64<<10)
	for {
		if err = conn.SetDeadline(time.Now().Add(sessionIdleTimeout)); err != nil {
			return err
		}
		frame, readErr := readSessionFrame(reader)
		if readErr == io.EOF {
			return nil
		}
		if readErr != nil {
			return readErr
		}
		response, failed := executeSessionRequest(frame)
		clear(frame)
		err = writeSessionFrame(conn, response)
		clear(response)
		if err != nil {
			return err
		}
		if failed {
			return fmt.Errorf("session command failed")
		}
	}
}
