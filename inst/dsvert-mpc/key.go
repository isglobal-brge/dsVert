package main

// Service identities are created only by an explicit runtime request. Private
// bytes stay in this process and its owner-only file, never in the R protocol.
import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func publicText(key []byte) string {
	n := new(big.Int).SetBytes(key)
	b, r := big.NewInt(52), new(big.Int)
	out := make([]byte, 45)
	for i := 44; i >= 0; i-- {
		n.QuoRem(n, b, r)
		out[i] = letters[r.Int64()]
	}
	return string(out)
}

func publicBytes(text string) ([]byte, error) {
	if len(text) == 45 && strings.IndexFunc(text, func(r rune) bool { return !strings.ContainsRune(letters, r) }) == -1 {
		n := new(big.Int)
		for _, c := range text {
			n.Mul(n, big.NewInt(52))
			n.Add(n, big.NewInt(int64(strings.IndexRune(letters, c))))
		}
		if n.BitLen() > 256 {
			return nil, errors.New("Invalid public key")
		}
		return n.FillBytes(make([]byte, 32)), nil
	}
	for _, e := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := e.DecodeString(text); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, errors.New("Invalid public key")
}

type keyFile struct {
	Version int    `json:"version"`
	Device  uint64 `json:"device"`
	Inode   uint64 `json:"inode"`
	Seed    []byte `json:"seed"`
}

func privateStat(path string, directory bool) (*syscall.Stat_t, error) {
	i, err := os.Lstat(path)
	if err != nil {
		return nil, errors.New("Private service storage is unavailable")
	}
	s, ok := i.Sys().(*syscall.Stat_t)
	mode := os.FileMode(0600)
	if directory {
		mode = 0700
	}
	if !ok || i.Mode().Perm() != mode || i.IsDir() != directory || i.Mode()&os.ModeSymlink != 0 || (!directory && (!i.Mode().IsRegular() || s.Nlink != 1)) || (os.Geteuid() != 0 && s.Uid != uint32(os.Geteuid())) {
		return nil, errors.New("Private service storage must belong to the service account with owner-only permissions")
	}
	return s, nil
}

func serviceKey(root string) (ed25519.PrivateKey, bool, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, false, errors.New("Invalid private service folder")
	}
	if os.Geteuid() == 0 { // A root console must never create a second service identity.
		if _, err := os.Stat(filepath.Join(root, "key")); err != nil {
			return nil, false, errors.New("Read the key through the running DataSHIELD service, not a root console")
		}
	} else if err := os.MkdirAll(root, 0700); err != nil {
		return nil, false, errors.New("Cannot create private service storage")
	}
	if _, err := privateStat(root, true); err != nil {
		return nil, false, err
	}
	_, priorLock := os.Stat(filepath.Join(root, "key.lock"))
	lock, err := os.OpenFile(filepath.Join(root, "key.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, false, errors.New("Cannot lock the service key")
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return nil, false, errors.New("Cannot lock the service key")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	path := filepath.Join(root, "key")
	replaced := priorLock == nil
	if _, err := os.Lstat(path); err == nil {
		s, err := privateStat(path, false)
		if err != nil {
			return nil, false, err
		}
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return nil, false, errors.New("Cannot read service key")
		}
		var record keyFile
		err = json.NewDecoder(f).Decode(&record)
		f.Close()
		if err != nil || record.Version != 1 || len(record.Seed) != ed25519.SeedSize {
			return nil, false, errors.New("Service key is damaged; restore its private volume or register a new key")
		}
		if record.Device == uint64(s.Dev) && record.Inode == s.Ino {
			key := ed25519.NewKeyFromSeed(record.Seed)
			clear(record.Seed)
			return key, false, nil
		}
		clear(record.Seed)
		if os.Geteuid() == 0 {
			return nil, false, errors.New("Copied service key: ask the running service for a new public key")
		}
		if err := os.Remove(path); err != nil {
			return nil, false, errors.New("Cannot replace copied service key")
		}
		replaced = true
	} else if !os.IsNotExist(err) {
		return nil, false, errors.New("Cannot inspect service key")
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, false, errors.New("Secure randomness is unavailable")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, false, errors.New("Cannot create service key")
	}
	i, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, false, errors.New("Cannot inspect service key")
	}
	s := i.Sys().(*syscall.Stat_t)
	record := keyFile{1, uint64(s.Dev), s.Ino, key.Seed()}
	err = json.NewEncoder(f).Encode(record)
	clear(record.Seed)
	if err == nil {
		err = f.Sync()
	}
	f.Close()
	if err != nil {
		clear(key)
		return nil, false, errors.New("Cannot save service key")
	}
	d, err := os.Open(root)
	if err == nil {
		err = d.Sync()
		d.Close()
	}
	if err != nil {
		clear(key)
		return nil, false, errors.New("Cannot save private service folder")
	}
	return key, replaced, nil
}

func handleServiceKey() {
	var in struct {
		Root    string `json:"root"`
		Message string `json:"message"`
	}
	mpcReadInput(&in)
	key, replaced, err := serviceKey(in.Root)
	if err != nil {
		mpcFatalError(err.Error())
	}
	defer clear(key)
	if in.Message != "" {
		msg, err := base64.StdEncoding.DecodeString(in.Message)
		if err != nil {
			mpcFatalError("Invalid signing message")
		}
		mpcWriteOutput(map[string]interface{}{"signature": base64.StdEncoding.EncodeToString(ed25519.Sign(key, msg))})
		return
	}
	mpcWriteOutput(map[string]interface{}{"key": publicText(key.Public().(ed25519.PublicKey)), "identity_pk": base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)), "replaced": replaced})
}
