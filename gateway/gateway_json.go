package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"syscall"
	"unicode/utf8"
)

const gatewayFileLimit = 1 << 20

func gatewayReadFile(name string) ([]byte, error) {
	file, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > gatewayFileLimit {
		return nil, errors.New("file is not a bounded regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, gatewayFileLimit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > gatewayFileLimit {
		return nil, errors.New("file is too large")
	}
	return data, nil
}

func gatewayJSONValue(dec *json.Decoder, depth int) error {
	if depth > 32 {
		return errors.New("JSON nesting is too deep")
	}
	token, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok || seen[name] {
				return errors.New("invalid or duplicate JSON key")
			}
			seen[name] = true
			if err := gatewayJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		token, err = dec.Token()
		if err != nil || token != json.Delim('}') {
			return errors.New("invalid JSON object")
		}
	case '[':
		for dec.More() {
			if err := gatewayJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		token, err = dec.Token()
		if err != nil || token != json.Delim(']') {
			return errors.New("invalid JSON array")
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}

func gatewayCheckJSON(data []byte) error {
	if !utf8.Valid(data) {
		return errors.New("invalid JSON encoding")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := gatewayJSONValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

func gatewayDecodeJSON(data []byte, target any) error {
	if err := gatewayCheckJSON(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(target)
}

func gatewayFields(data []byte, names ...string) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil || fields == nil || len(fields) != len(names) {
		return errors.New("invalid object fields")
	}
	for _, name := range names {
		if _, ok := fields[name]; !ok {
			return errors.New("invalid object fields")
		}
	}
	return nil
}
