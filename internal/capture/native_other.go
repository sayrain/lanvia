//go:build !darwin || !cgo

package capture

func Request(hash string, ticket []byte) (Device, error) { return nil, Unsupported }
