//go:build dev

package main

import (
	"log"

	"github.com/fount-labs/fount-broker/internal/channel"
	"github.com/fount-labs/fount-broker/internal/link"
	"github.com/fount-labs/fount-broker/internal/policy"
)

// coordinator is FOUNT_BROKER_COORDINATOR and its repo, or none: a dev build
// never falls back to the production coordinator, so a debug build or live run
// that forgot the variable can't send work to production.
func coordinator() (origin, repo string) {
	return policy.CoordinatorDev()
}

// coordinatorCheck checks a coordinator built from repo, for its channel
// key; "unattested" takes a dev coordinator's document, which no hardware
// vouches for.
func coordinatorCheck(repo string) (link.KeyChecker, error) {
	if repo == "unattested" {
		log.Printf("the coordinator's channel is unattested: nothing vouches for it")
		return link.CheckUnattestedKey, nil
	}
	return link.TinfoilKeyChecker(repo, channel.KeyID)
}
