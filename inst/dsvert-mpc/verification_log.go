package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Shared persistence only. Protocol-specific parties, barriers and ordering
// remain at the caller; this helper does not define an MPC check schedule.
func verificationPendingPath(f *federation, peer string, digest [32]byte) string {
	return incidentPath(f, peer) + "." + hex.EncodeToString(digest[:]) + ".pending"
}
func recordVerification(fed *federation, peer string, digest [32]byte, reason string) error {
	record := struct{ Time, Peer, Plan, Reason string }{time.Now().UTC().Format(time.RFC3339), peer, hex.EncodeToString(digest[:]), "cross-sum consistency check failed"}
	record.Reason = reason
	// The lock is created before either share leaves the worker. A lost client
	// cannot silently reset an unfinished consistency check by reconnecting.
	path := incidentPath(fed, peer)
	if reason == "verification pending" {
		path = verificationPendingPath(fed, peer, digest)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if os.IsExist(err) {
		return auditVerification(fed.root, record)
	}
	if err != nil {
		return errors.New("Cannot persist the cross-sum incident; keep this service offline")
	}
	if err = json.NewEncoder(f).Encode(record); err != nil {
		f.Close()
		return err
	}
	err = f.Sync()
	f.Close()
	if err != nil {
		return err
	}
	d, err := os.Open(fed.root)
	if err != nil {
		return err
	}
	err = d.Sync()
	d.Close()
	if err != nil {
		return err
	}
	return auditVerification(fed.root, record)
}
func auditVerification(root string, record interface{}) error {
	f, err := os.OpenFile(filepath.Join(root, "cross-incidents.jsonl"), os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return errors.New("Cannot write the cross-sum incident log")
	}
	defer f.Close()
	if err = json.NewEncoder(f).Encode(record); err != nil {
		return err
	}
	return f.Sync()
}
