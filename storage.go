package main

import (
	"fmt"

	"github.com/edsilegxrepo/ots/pkg/storage"
	"github.com/edsilegxrepo/ots/pkg/storage/factory"
	redisstorage "github.com/edsilegxrepo/ots/pkg/storage/redis"
)

func getStorageByType(t string) (storage.Storage, error) {
	return getStorageWithRedisCredentials(t, redisstorage.Credentials{})
}

func getStorageWithRedisCredentials(t string, creds redisstorage.Credentials) (storage.Storage, error) {
	if t == "mem" {
		t = "memory://"
	}
	s, err := factory.CreateStorageEngineWithRedisCredentials(t, creds)
	if err != nil {
		return nil, fmt.Errorf("creating storage engine for %q: %w", t, err)
	}
	return s, nil
}
