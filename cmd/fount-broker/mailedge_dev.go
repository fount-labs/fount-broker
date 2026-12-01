//go:build dev

package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/fount-labs/fount-broker/internal/mail"
	"github.com/fount-labs/fount-broker/internal/policy"
	"github.com/fount-labs/fount-broker/internal/route"
)

// mailEdge is FOUNT_BROKER_MAIL_EDGE's unattested edge, the attested edge
// FOUNT_BROKER_MAIL_EDGE_HOST and FOUNT_BROKER_MAIL_EDGE_REPO name, or the
// policy's.
func mailEdge() (mail.Edge, error) {
	base := policy.MailEdgeDev()
	host, repo := policy.MailEdgeAtDev()
	switch {
	case base != "" && (host != "" || repo != ""):
		return nil, errors.New("FOUNT_BROKER_MAIL_EDGE names an unattested edge and FOUNT_BROKER_MAIL_EDGE_HOST or _REPO an attested one: set one or the other")
	case base != "":
		return route.NewDevMailEdge(base), nil
	case host == "" && repo == "":
		return route.NewMailEdge(), nil
	case host == "" || repo == "":
		return nil, errors.New("FOUNT_BROKER_MAIL_EDGE_HOST and FOUNT_BROKER_MAIL_EDGE_REPO are set together")
	case strings.ContainsAny(host, "/:"):
		return nil, fmt.Errorf("FOUNT_BROKER_MAIL_EDGE_HOST %q is a hostname, not a URL", host)
	}
	return route.NewMailEdgeAt(host, repo), nil
}
