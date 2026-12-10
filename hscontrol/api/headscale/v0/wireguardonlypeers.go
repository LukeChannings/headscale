package apiv0

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/scope"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// WireGuardOnlyPeer is an external WireGuard peer that runs no Tailscale
// client, such as a VPN provider's relay. A node sees it only through a
// connection, and the policy does not reach it: the peer itself decides
// which keys it answers.
type WireGuardOnlyPeer struct {
	ID                   string                     `json:"id"`
	Name                 string                     `json:"name"`
	User                 *OwnerUser                 `doc:"The user the peer appears under in clients."                              json:"user"`
	PublicKey            string                     `doc:"The peer's WireGuard key, as nodekey:<hex>."                              json:"publicKey"`
	AllowedIPs           []string                   `doc:"What the peer routes; 0.0.0.0/0 and ::/0 make it an exit node."           json:"allowedIps"           nullable:"false"`
	Endpoints            []string                   `doc:"Where the peer listens, as address:port."                                 json:"endpoints"            nullable:"false"`
	Addresses            []string                   `doc:"The peer's tailnet addresses, from the node pool. IPv4 first."            json:"addresses"            nullable:"false"`
	ExitNodeDNSResolvers []string                   `doc:"The resolvers a node uses while the peer is its exit node."               json:"exitNodeDnsResolvers" nullable:"false"`
	SuggestExitNode      bool                       `doc:"Clients may suggest the peer as an exit node."                            json:"suggestExitNode"`
	Tags                 []string                   `json:"tags"                                                                    nullable:"false"`
	Location             *WireGuardOnlyPeerLocation `doc:"Where the peer is, which clients group exit nodes by; null when not set." json:"location"`
	Connections          []WireGuardConnection      `doc:"The nodes that see the peer, by node ID."                                 json:"connections"          nullable:"false"`
	Created              time.Time                  `json:"created"`
	Updated              time.Time                  `json:"updated"`
}

// WireGuardOnlyPeerLocation is where a peer is, as clients show it.
type WireGuardOnlyPeerLocation struct {
	Country     string  `doc:"The country's name, such as Sweden."               json:"country"     maxLength:"128"`
	CountryCode string  `doc:"ISO 3166-1 alpha-2, upper case, such as SE."       json:"countryCode" maxLength:"2"   minLength:"2"`
	City        string  `doc:"The city's name, such as Stockholm."               json:"city"        maxLength:"128"`
	CityCode    string  `doc:"A short code of the city, such as sto."            json:"cityCode"    maxLength:"16"`
	Latitude    float64 `json:"latitude"                                         maximum:"90"       minimum:"-90"`
	Longitude   float64 `json:"longitude"                                        maximum:"180"      minimum:"-180"`
	Priority    int     `doc:"Higher is preferred among the peers of one place." json:"priority"`
}

// WireGuardOnlyPeerLocationBody is where a peer is, in a body.
type WireGuardOnlyPeerLocationBody struct {
	Country     string        `doc:"The country's name, such as Sweden."               json:"country"           maxLength:"128"`
	CountryCode string        `doc:"ISO 3166-1 alpha-2, upper case, such as SE."       json:"countryCode"       maxLength:"2"   minLength:"2"`
	City        string        `doc:"The city's name, such as Stockholm."               json:"city"              maxLength:"128"`
	CityCode    string        `doc:"A short code of the city, such as sto."            json:"cityCode"          maxLength:"16"`
	Latitude    float64       `json:"latitude"                                         maximum:"90"             minimum:"-90"`
	Longitude   float64       `json:"longitude"                                        maximum:"180"            minimum:"-180"`
	Priority    Optional[int] `doc:"Higher is preferred among the peers of one place." json:"priority,omitzero"`
}

// WireGuardOnlyPeerList is a page of WireGuard-only peers.
type WireGuardOnlyPeerList struct {
	Peers         []WireGuardOnlyPeer `json:"peers"                                                                                  nullable:"false"`
	NextPageToken string              `doc:"Present when more rows can follow; send it back as pageToken. Missing on the last page." json:"nextPageToken,omitempty"`
}

// WireGuardConnection lets one node use one WireGuard-only peer. A VPN
// provider has a few devices for an account, so a peer has few of them.
type WireGuardConnection struct {
	Node         NodeReference `json:"node"`
	PeerID       string        `json:"peerId"`
	IPv4MasqAddr string        `doc:"The node's source address towards the peer; \"\" when not set." json:"ipv4MasqAddr"`
	IPv6MasqAddr string        `doc:"The node's source address towards the peer; \"\" when not set." json:"ipv6MasqAddr"`
	Created      time.Time     `json:"created"`
}

// CreateWireGuardOnlyPeerBody is the body of POST /wireguard-only-peers.
type CreateWireGuardOnlyPeerBody struct {
	UserID               string                                  `doc:"The user the peer appears under in clients." json:"userId"    maxLength:"20"`
	Name                 string                                  `doc:"Unique among the peers."                     json:"name"      maxLength:"63"   minLength:"1"`
	PublicKey            string                                  `doc:"As nodekey:<hex>, or WireGuard's base64."    json:"publicKey" maxLength:"128"`
	AllowedIPs           []string                                `json:"allowedIps"                                 maxItems:"64"    minItems:"1"     nullable:"false"`
	Endpoints            []string                                `json:"endpoints"                                  maxItems:"16"    minItems:"1"     nullable:"false"`
	ExitNodeDNSResolvers Optional[[]string]                      `json:"exitNodeDnsResolvers,omitzero"              maxItems:"8"     nullable:"false"`
	SuggestExitNode      Optional[bool]                          `json:"suggestExitNode,omitzero"`
	Tags                 Optional[[]string]                      `json:"tags,omitzero"                              maxItems:"64"    nullable:"false"`
	Location             Optional[WireGuardOnlyPeerLocationBody] `json:"location,omitzero"`
}

// ReplaceWireGuardOnlyPeerBody is the body of PUT
// /wireguard-only-peers/{id}. A field left out is cleared; the addresses and
// the user stay.
type ReplaceWireGuardOnlyPeerBody struct {
	Name                 string                                  `doc:"Unique among the peers."                  json:"name"      maxLength:"63"   minLength:"1"`
	PublicKey            string                                  `doc:"As nodekey:<hex>, or WireGuard's base64." json:"publicKey" maxLength:"128"`
	AllowedIPs           []string                                `json:"allowedIps"                              maxItems:"64"    minItems:"1"     nullable:"false"`
	Endpoints            []string                                `json:"endpoints"                               maxItems:"16"    minItems:"1"     nullable:"false"`
	ExitNodeDNSResolvers Optional[[]string]                      `json:"exitNodeDnsResolvers,omitzero"           maxItems:"8"     nullable:"false"`
	SuggestExitNode      Optional[bool]                          `json:"suggestExitNode,omitzero"`
	Tags                 Optional[[]string]                      `json:"tags,omitzero"                           maxItems:"64"    nullable:"false"`
	Location             Optional[WireGuardOnlyPeerLocationBody] `json:"location,omitzero"`
}

// PutWireGuardConnectionBody is the body of PUT
// /wireguard-only-peers/{id}/connections/{nodeId}.
type PutWireGuardConnectionBody struct {
	IPv4MasqAddr Optional[string] `doc:"The IPv4 source address the peer gave the node's key." json:"ipv4MasqAddr,omitzero" maxLength:"15"`
	IPv6MasqAddr Optional[string] `doc:"The IPv6 source address the peer gave the node's key." json:"ipv6MasqAddr,omitzero" maxLength:"45"`
}

// peerSpec is what a create and a replace both set.
type peerSpec struct {
	name, publicKey      string
	allowedIPs           []string
	endpoints            []string
	exitNodeDNSResolvers Optional[[]string]
	suggestExitNode      Optional[bool]
	tags                 Optional[[]string]
	location             Optional[WireGuardOnlyPeerLocationBody]
}

func (b *CreateWireGuardOnlyPeerBody) spec() peerSpec {
	return peerSpec{
		b.Name, b.PublicKey, b.AllowedIPs, b.Endpoints,
		b.ExitNodeDNSResolvers, b.SuggestExitNode, b.Tags, b.Location,
	}
}

func (b *ReplaceWireGuardOnlyPeerBody) spec() peerSpec {
	return peerSpec{
		b.Name, b.PublicKey, b.AllowedIPs, b.Endpoints,
		b.ExitNodeDNSResolvers, b.SuggestExitNode, b.Tags, b.Location,
	}
}

func (b *CreateWireGuardOnlyPeerBody) fieldErrors() []FieldError {
	_, errs := b.spec().peer()

	_, err := pathID[types.UserID](b.UserID)
	if err != nil {
		errs = append(errs, FieldError{Location: userIDField, Message: notUserID})
	}

	return errs
}

func (b *ReplaceWireGuardOnlyPeerBody) fieldErrors() []FieldError {
	_, errs := b.spec().peer()

	return errs
}

func (b *PutWireGuardConnectionBody) fieldErrors() []FieldError {
	_, errs := b.connection()

	return errs
}

// peer is the peer s describes, or what is wrong with s.
func (s peerSpec) peer() (*types.WireGuardOnlyPeer, []FieldError) {
	var errs []FieldError

	p := &types.WireGuardOnlyPeer{Name: s.name}

	err := types.ValidateUserText(s.name)
	if err != nil {
		errs = append(
			errs,
			FieldError{Location: peerNameField, Message: hasControlCharacter},
		)
	}

	p.PublicKey, err = parseWireGuardKey(s.publicKey)
	if err != nil {
		errs = append(
			errs,
			FieldError{
				Location: "body.publicKey",
				Message:  "is not a WireGuard public key",
			},
		)
	}

	for i, ip := range s.allowedIPs {
		pfx, err := netip.ParsePrefix(ip)
		if err != nil || pfx != pfx.Masked() {
			errs = append(
				errs,
				FieldError{
					Location: fmt.Sprintf("body.allowedIps[%d]", i),
					Message:  "is not a prefix",
				},
			)

			continue
		}

		p.AllowedIPs = append(p.AllowedIPs, pfx)
	}

	for i, ep := range s.endpoints {
		ap, err := netip.ParseAddrPort(ep)
		if err != nil {
			errs = append(
				errs,
				FieldError{
					Location: fmt.Sprintf("body.endpoints[%d]", i),
					Message:  "is not an address:port",
				},
			)

			continue
		}

		p.Endpoints = append(p.Endpoints, ap)
	}

	extra := &types.WireGuardOnlyPeerExtraConfig{}

	for i, r := range s.exitNodeDNSResolvers.Value {
		_, err := netip.ParseAddr(r)
		if err != nil {
			errs = append(
				errs,
				FieldError{
					Location: fmt.Sprintf("body.exitNodeDnsResolvers[%d]", i),
					Message:  "is not an IP address",
				},
			)

			continue
		}

		extra.ExitNodeDNSResolvers = append(extra.ExitNodeDNSResolvers, r)
	}

	for i, t := range s.tags.Value {
		if len(t) <= len("tag:") || !strings.HasPrefix(t, "tag:") {
			errs = append(
				errs,
				FieldError{
					Location: fmt.Sprintf("body.tags[%d]", i),
					Message:  "is not a tag",
				},
			)

			continue
		}

		extra.Tags = append(extra.Tags, t)
	}

	if s.suggestExitNode.Value {
		extra.SuggestExitNode = new(true)
	}

	if l := s.location; l.Set {
		extra.Location = &tailcfg.Location{
			Country:     l.Value.Country,
			CountryCode: l.Value.CountryCode,
			City:        l.Value.City,
			CityCode:    l.Value.CityCode,
			Latitude:    l.Value.Latitude,
			Longitude:   l.Value.Longitude,
			Priority:    l.Value.Priority.Value,
		}
	}

	if len(extra.ExitNodeDNSResolvers) > 0 || len(extra.Tags) > 0 ||
		extra.SuggestExitNode != nil || extra.Location != nil {
		p.ExtraConfig = extra
	}

	return p, errs
}

// parseWireGuardKey reads a key as Headscale writes it, or as WireGuard
// does, which is how a VPN provider lists its relays.
func parseWireGuardKey(s string) (key.NodePublic, error) {
	var k key.NodePublic

	err := k.UnmarshalText([]byte(s))
	if err == nil {
		return k, nil
	}

	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) != 32 {
		return k, errNoWireGuardKey
	}

	err = k.UnmarshalText([]byte("nodekey:" + hex.EncodeToString(raw)))

	return k, err
}

func (b *PutWireGuardConnectionBody) connection() (*types.WireGuardConnection, []FieldError) {
	var (
		c    types.WireGuardConnection
		errs []FieldError
	)

	if b.IPv4MasqAddr.Set {
		a, err := netip.ParseAddr(b.IPv4MasqAddr.Value)
		if err != nil || !a.Is4() {
			errs = append(
				errs,
				FieldError{
					Location: "body.ipv4MasqAddr",
					Message:  "is not an IPv4 address",
				},
			)
		} else {
			c.IPv4MasqAddr = &a
		}
	}

	if b.IPv6MasqAddr.Set {
		a, err := netip.ParseAddr(b.IPv6MasqAddr.Value)
		if err != nil || !a.Is6() || a.Is4In6() {
			errs = append(
				errs,
				FieldError{
					Location: "body.ipv6MasqAddr",
					Message:  "is not an IPv6 address",
				},
			)
		} else {
			c.IPv6MasqAddr = &a
		}
	}

	if !b.IPv4MasqAddr.Set && !b.IPv6MasqAddr.Set {
		errs = append(
			errs,
			FieldError{
				Location: "body",
				Message:  "needs ipv4MasqAddr, ipv6MasqAddr or both",
			},
		)
	}

	return &c, errs
}

type (
	wireGuardOnlyPeerIDInput struct {
		ID string `doc:"The ID of the WireGuard-only peer." path:"id"`
	}

	listWireGuardOnlyPeersInput struct {
		PageQuery
	}

	createWireGuardOnlyPeerInput struct {
		Body CreateWireGuardOnlyPeerBody
	}

	createdWireGuardOnlyPeerOutput struct {
		Location string `header:"Location"`
		Body     WireGuardOnlyPeer
	}

	replaceWireGuardOnlyPeerInput struct {
		ID   string `doc:"The ID of the WireGuard-only peer." path:"id"`
		Body ReplaceWireGuardOnlyPeerBody
	}

	wireGuardConnectionInput struct {
		ID     string `doc:"The ID of the WireGuard-only peer." path:"id"`
		NodeID string `doc:"The ID of the node."                path:"nodeId"`
	}

	putWireGuardConnectionInput struct {
		ID     string `doc:"The ID of the WireGuard-only peer." path:"id"`
		NodeID string `doc:"The ID of the node."                path:"nodeId"`
		Body   PutWireGuardConnectionBody
	}
)

var (
	wireGuardOnlyPeerNotFound = onError(
		db.ErrWireGuardOnlyPeerNotFound,
		CodeNotFound,
		"No WireGuard-only peer has this ID.",
	)
	wireGuardConnectionNotFound = onError(
		db.ErrWireGuardConnectionNotFound,
		CodeNotFound,
		"The node has no connection to this peer.",
	)
	wireGuardConnectionNodeNotFound = onError(
		state.ErrWireGuardConnectionNodeNotFound,
		CodeNotFound,
		"No node has this ID.",
	)
	wireGuardOnlyPeerNameTaken = onError(
		db.ErrWireGuardOnlyPeerAlreadyExists,
		CodeNameTaken,
		"Another WireGuard-only peer has this name.",
	)
)

// peerNameField is where a peer body names the peer.
const peerNameField = "body.name"

// maxWireGuardOnlyPeerBody bounds a peer body: a few short lists.
const maxWireGuardOnlyPeerBody = 16 << 10

func registerWireGuardOnlyPeers(api huma.API, b Backend) {
	tags := []string{"WireGuard-only peers"}

	register(api, huma.Operation{
		OperationID: "listWireGuardOnlyPeers",
		Method:      http.MethodGet,
		Path:        Prefix + "/wireguard-only-peers",
		Summary:     "List WireGuard-only peers",
		Description: "In ID order.",
		Tags:        tags,
	}, needs(scope.DevicesCoreRead), nil, func(_ context.Context, in *listWireGuardOnlyPeersInput) (*struct{ Body WireGuardOnlyPeerList }, error) {
		pg, err := openPage[uint64](in.PageQuery, "wireguardOnlyPeers")
		if err != nil {
			return nil, err
		}

		rows, next := cutPage(
			pg,
			b.State.ListWireGuardOnlyPeers(),
			func(p *types.WireGuardOnlyPeer) uint64 {
				return p.ID.Uint64()
			},
		)

		list := WireGuardOnlyPeerList{
			Peers:         make([]WireGuardOnlyPeer, 0, len(rows)),
			NextPageToken: next,
		}
		for _, p := range rows {
			list.Peers = append(list.Peers, wireGuardOnlyPeerOf(b, p))
		}

		return &struct{ Body WireGuardOnlyPeerList }{Body: list}, nil
	})

	register(api, huma.Operation{
		OperationID: "getWireGuardOnlyPeer",
		Method:      http.MethodGet,
		Path:        Prefix + "/wireguard-only-peers/{id}",
		Summary:     "Read one WireGuard-only peer",
		Tags:        tags,
	}, needs(scope.DevicesCoreRead), []answer{wireGuardOnlyPeerNotFound}, func(_ context.Context, in *wireGuardOnlyPeerIDInput) (*struct{ Body WireGuardOnlyPeer }, error) {
		p, err := lookupWireGuardOnlyPeer(b, in.ID)
		if err != nil {
			return nil, err
		}

		return &struct{ Body WireGuardOnlyPeer }{Body: wireGuardOnlyPeerOf(b, p)}, nil
	})

	register(api, huma.Operation{
		OperationID:   "createWireGuardOnlyPeer",
		Method:        http.MethodPost,
		Path:          Prefix + "/wireguard-only-peers",
		Summary:       "Create a WireGuard-only peer",
		Description:   "The peer gets addresses from the node pool. It reaches no node until a connection to it is made.",
		Tags:          tags,
		DefaultStatus: http.StatusCreated,
		MaxBodyBytes:  maxWireGuardOnlyPeerBody,
	}, needs(scope.DevicesCore), []answer{wireGuardOnlyPeerNameTaken}, func(_ context.Context, in *createWireGuardOnlyPeerInput) (*createdWireGuardOnlyPeerOutput, error) {
		p, _ := in.Body.spec().peer() // checked in fieldErrors
		p.UserID, _ = pathID[types.UserID](in.Body.UserID)

		_, err := b.State.GetUserByID(p.UserID)
		if err != nil {
			pr := newProblem(CodeInvalidField, "A field is not valid.")
			pr.Errors = []FieldError{
				{Location: userIDField, Message: "no user has this ID"},
			}

			return nil, pr
		}

		err = b.State.CreateWireGuardOnlyPeer(p)
		if err != nil {
			return nil, err
		}

		out := wireGuardOnlyPeerOf(b, p)

		return &createdWireGuardOnlyPeerOutput{
			Location: Prefix + "/wireguard-only-peers/" + out.ID,
			Body:     out,
		}, nil
	})

	register(api, huma.Operation{
		OperationID:  "replaceWireGuardOnlyPeer",
		Method:       http.MethodPut,
		Path:         Prefix + "/wireguard-only-peers/{id}",
		Summary:      "Replace a WireGuard-only peer",
		Description:  "Sets every field of the body, and clears one left out; the addresses, the user and the connections stay. The nodes connected to the peer get it at once.",
		Tags:         tags,
		MaxBodyBytes: maxWireGuardOnlyPeerBody,
	}, needs(scope.DevicesCore), []answer{wireGuardOnlyPeerNotFound, wireGuardOnlyPeerNameTaken}, func(_ context.Context, in *replaceWireGuardOnlyPeerInput) (*struct{ Body WireGuardOnlyPeer }, error) {
		old, err := lookupWireGuardOnlyPeer(b, in.ID)
		if err != nil {
			return nil, err
		}

		p, _ := in.Body.spec().peer() // checked in fieldErrors
		p.ID = old.ID
		p.UpdatedAt = time.Now()

		changes, err := b.State.UpdateWireGuardOnlyPeer(p)
		if err != nil {
			return nil, err
		}

		b.Change(changes...)

		p, err = lookupWireGuardOnlyPeer(b, in.ID)
		if err != nil {
			return nil, err
		}

		return &struct{ Body WireGuardOnlyPeer }{Body: wireGuardOnlyPeerOf(b, p)}, nil
	})

	register(api, huma.Operation{
		OperationID:   "deleteWireGuardOnlyPeer",
		Method:        http.MethodDelete,
		Path:          Prefix + "/wireguard-only-peers/{id}",
		Summary:       "Delete a WireGuard-only peer",
		Description:   "With its connections; the nodes connected to it lose it at once.",
		Tags:          tags,
		DefaultStatus: http.StatusNoContent,
	}, needs(scope.DevicesCore), []answer{wireGuardOnlyPeerNotFound}, func(_ context.Context, in *wireGuardOnlyPeerIDInput) (*struct{}, error) {
		id, err := pathID[types.NodeID](in.ID)
		if err != nil {
			return nil, err
		}

		changes, err := b.State.DeleteWireGuardOnlyPeer(id)
		if err != nil {
			return nil, err
		}

		b.Change(changes...)

		return nil, nil //nolint:nilnil // 204 has no body
	})

	register(api, huma.Operation{
		OperationID:  "putWireGuardConnection",
		Method:       http.MethodPut,
		Path:         Prefix + "/wireguard-only-peers/{id}/connections/{nodeId}",
		Summary:      "Connect a node to a WireGuard-only peer",
		Description:  "Makes the connection, or replaces its addresses. The node gets the peer at once, and uses the masquerade addresses as its source towards it.",
		Tags:         tags,
		MaxBodyBytes: maxWireGuardOnlyPeerBody,
	}, needs(scope.DevicesCore), []answer{wireGuardOnlyPeerNotFound, wireGuardConnectionNodeNotFound}, func(_ context.Context, in *putWireGuardConnectionInput) (*struct{ Body WireGuardConnection }, error) {
		p, err := lookupWireGuardOnlyPeer(b, in.ID)
		if err != nil {
			return nil, err
		}

		nodeID, err := pathID[types.NodeID](in.NodeID)
		if err != nil {
			return nil, err
		}

		c, _ := in.Body.connection() // checked in fieldErrors
		c.NodeID, c.WGPeerID = nodeID, p.ID

		changes, err := b.State.PutWireGuardConnection(c)
		if err != nil {
			return nil, err
		}

		b.Change(changes...)

		for _, stored := range b.State.ListWireGuardConnections(p.ID) {
			if stored.NodeID == nodeID {
				return &struct{ Body WireGuardConnection }{
					Body: wireGuardConnectionOf(b, stored),
				}, nil
			}
		}

		return nil, db.ErrWireGuardConnectionNotFound
	})

	register(api, huma.Operation{
		OperationID:   "deleteWireGuardConnection",
		Method:        http.MethodDelete,
		Path:          Prefix + "/wireguard-only-peers/{id}/connections/{nodeId}",
		Summary:       "Disconnect a node from a WireGuard-only peer",
		Description:   "The node loses the peer at once.",
		Tags:          tags,
		DefaultStatus: http.StatusNoContent,
	}, needs(scope.DevicesCore), []answer{wireGuardConnectionNotFound}, func(_ context.Context, in *wireGuardConnectionInput) (*struct{}, error) {
		peerID, err := pathID[types.NodeID](in.ID)
		if err != nil {
			return nil, err
		}

		nodeID, err := pathID[types.NodeID](in.NodeID)
		if err != nil {
			return nil, err
		}

		changes, err := b.State.DeleteWireGuardConnection(nodeID, peerID)
		if err != nil {
			return nil, err
		}

		b.Change(changes...)

		return nil, nil //nolint:nilnil // 204 has no body
	})
}

func lookupWireGuardOnlyPeer(b Backend, s string) (*types.WireGuardOnlyPeer, error) {
	id, err := pathID[types.NodeID](s)
	if err != nil {
		return nil, err
	}

	p, ok := b.State.GetWireGuardOnlyPeer(id)
	if !ok {
		return nil, db.ErrWireGuardOnlyPeerNotFound
	}

	return p, nil
}

func wireGuardOnlyPeerOf(b Backend, p *types.WireGuardOnlyPeer) WireGuardOnlyPeer {
	out := WireGuardOnlyPeer{
		ID:                   strconv.FormatUint(p.ID.Uint64(), 10),
		Name:                 p.Name,
		User:                 ownerUser(p.User.View()),
		PublicKey:            p.PublicKey.String(),
		AllowedIPs:           make([]string, 0, len(p.AllowedIPs)),
		Endpoints:            make([]string, 0, len(p.Endpoints)),
		Addresses:            make([]string, 0, 2),
		ExitNodeDNSResolvers: []string{},
		Tags:                 []string{},
		Connections:          []WireGuardConnection{},
		Created:              p.CreatedAt.UTC(),
		Updated:              p.UpdatedAt.UTC(),
	}

	for _, pfx := range p.AllowedIPs {
		out.AllowedIPs = append(out.AllowedIPs, pfx.String())
	}

	for _, ep := range p.Endpoints {
		out.Endpoints = append(out.Endpoints, ep.String())
	}

	for _, ip := range p.IPs() {
		out.Addresses = append(out.Addresses, ip.String())
	}

	for _, c := range b.State.ListWireGuardConnections(p.ID) {
		out.Connections = append(out.Connections, wireGuardConnectionOf(b, c))
	}

	if extra := p.ExtraConfig; extra != nil {
		out.ExitNodeDNSResolvers = append(
			out.ExitNodeDNSResolvers,
			extra.ExitNodeDNSResolvers...)
		out.Tags = append(out.Tags, extra.Tags...)
		out.SuggestExitNode = extra.SuggestExitNode != nil && *extra.SuggestExitNode

		if l := extra.Location; l != nil {
			out.Location = &WireGuardOnlyPeerLocation{
				Country:     l.Country,
				CountryCode: l.CountryCode,
				City:        l.City,
				CityCode:    l.CityCode,
				Latitude:    l.Latitude,
				Longitude:   l.Longitude,
				Priority:    l.Priority,
			}
		}
	}

	return out
}

func wireGuardConnectionOf(
	b Backend,
	c *types.WireGuardConnection,
) WireGuardConnection {
	out := WireGuardConnection{
		Node:    NodeReference{ID: strconv.FormatUint(c.NodeID.Uint64(), 10)},
		PeerID:  strconv.FormatUint(c.WGPeerID.Uint64(), 10),
		Created: c.CreatedAt.UTC(),
	}

	if n, ok := b.State.GetNodeByID(c.NodeID); ok {
		out.Node.Name = n.GivenName()
	}

	if c.IPv4MasqAddr != nil {
		out.IPv4MasqAddr = c.IPv4MasqAddr.String()
	}

	if c.IPv6MasqAddr != nil {
		out.IPv6MasqAddr = c.IPv6MasqAddr.String()
	}

	return out
}

var errNoWireGuardKey = errors.New("not a WireGuard public key")
