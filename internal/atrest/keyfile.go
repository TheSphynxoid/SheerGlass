package atrest

import (
	"bytes"
	"errors"
	"fmt"
)

// A master key kept in a file, encrypted with another master key: a rotation
// of the master key keeps the old one so, under the new one, until nothing
// needs it any more. The file is
//
//	"SGK" 01 | the key, as a sealed value
//
// sealed with the wrapping key of the master key it is kept under, for a
// place that holds what the file is for: so the header names that master key
// by its id.
var keyFileMagic = []byte{'S', 'G', 'K', 1}

func keyFilePlace(what string) Place {
	return Place{Table: "atrest/keyfile", Column: "master", Row: []string{what}}
}

// SealKeyFile is the content of a file that keeps the master key key under the
// master key under, for what.
func SealKeyFile(key, under []byte, what string) ([]byte, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("atrest: a master key has %d bytes, want %d", len(key), KeySize)
	}
	wrapping, err := MasterKey(under)
	if err != nil {
		return nil, err
	}
	s, err := wrapping.Seal(keyFilePlace(what), key)
	if err != nil {
		return nil, err
	}
	return append(bytes.Clone(keyFileMagic), s.b...), nil
}

// KeyFileUnder is the id of the master key that the content b of a key file
// is kept under.
func KeyFileUnder(b []byte) (KeyID, error) {
	var s Sealed
	if !bytes.HasPrefix(b, keyFileMagic) {
		return KeyID{}, fmt.Errorf("%w: it is not a key file", ErrCannotOpen)
	}
	if err := s.Scan(b[len(keyFileMagic):]); err != nil {
		return KeyID{}, fmt.Errorf("%w: it is damaged", ErrCannotOpen)
	}
	id, _ := s.KeyID()
	return id, nil
}

// OpenKeyFile opens what SealKeyFile made with the same under and what.
func OpenKeyFile(b, under []byte, what string) ([]byte, error) {
	if isNewer(b, keyFileMagic) {
		return nil, ErrNewerVersion
	}
	if _, err := KeyFileUnder(b); err != nil {
		return nil, err
	}
	var s Sealed
	_ = s.Scan(b[len(keyFileMagic):])
	wrapping, err := MasterKey(under)
	if err != nil {
		return nil, err
	}
	key, err := wrapping.Open(keyFilePlace(what), s)
	if err != nil {
		return nil, err
	}
	if len(key) != KeySize {
		clear(key)
		return nil, errors.New("atrest: the key file holds no master key")
	}
	return key, nil
}
