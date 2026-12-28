package main

import (
	"errors"
	"sort"
	"strings"
	"unicode"
)

var sessionTrust map[string]bool

func parseTrust(values []string) (map[string]bool, error) {
	keys := make(map[string]bool)
	for _, value := range values {
		for _, token := range strings.FieldsFunc(value, func(r rune) bool { return unicode.IsSpace(r) || r == ',' || r == '\'' || r == '"' }) {
			key, err := publicBytes(token)
			if err != nil {
				return nil, errors.New("dsvert.trusted contains an invalid public key; paste public keys separated by commas or spaces")
			}
			keys[string(key)] = true
		}
	}
	return keys, nil
}

func handleTrust() {
	if !commandSessionActive {
		mpcFatalError("Public lists require a running service session")
	}
	var in struct {
		Values []string `json:"values"`
	}
	mpcReadInput(&in)
	if sessionTrust == nil {
		var err error
		sessionTrust, err = parseTrust(in.Values)
		if err != nil {
			mpcFatalError(err.Error())
		}
	}
	keys := []string{}
	for raw := range sessionTrust {
		keys = append(keys, publicText([]byte(raw)))
	}
	sort.Strings(keys)
	mpcWriteOutput(map[string]interface{}{"keys": keys})
}
