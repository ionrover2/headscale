package mapper

import (
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/types/views"
)

// NodeCanHaveTagChecker is an interface for checking if a node can have a tag.
type NodeCanHaveTagChecker interface {
	NodeCanHaveTag(node types.NodeView, tag string) bool
}

func tailNodes(
	nodes views.Slice[types.NodeView],
	capVer tailcfg.CapabilityVersion,
	checker NodeCanHaveTagChecker,
	primaryRouteFunc routeFilterFunc,
	cfg *types.Config,
) ([]*tailcfg.Node, error) {
	tNodes := make([]*tailcfg.Node, 0, nodes.Len())

	for _, node := range nodes.All() {
		tNode, err := tailNode(
			node,
			capVer,
			checker,
			primaryRouteFunc,
			cfg,
		)
		if err != nil {
			return nil, err
		}

		tNodes = append(tNodes, tNode)
	}

	return tNodes, nil
}

// tailNode converts a Node into a Tailscale Node.
func tailNode(
	node types.NodeView,
	capVer tailcfg.CapabilityVersion,
	checker NodeCanHaveTagChecker,
	primaryRouteFunc routeFilterFunc,
	cfg *types.Config,
) (*tailcfg.Node, error) {
	addrs := node.Prefixes()

	var derp int

	// TODO(kradalby): legacyDERP was removed in tailscale/tailscale@2fc4455e6dd9ab7f879d4e2f7cffc2be81f14077
	// and should be removed after 111 is the minimum capver.
	var legacyDERP string
	if node.Hostinfo().Valid() && node.Hostinfo().NetInfo().Valid() {
		derp = node.Hostinfo().NetInfo().PreferredDERP()
		legacyDERP = "127.3.3.40:" + strconv.Itoa(derp)
	} else {
		legacyDERP = "127.3.3.40:0" // Zero means disconnected or unknown.
	}

	var keyExpiry time.Time
	if node.Expiry().Valid() {
		keyExpiry = node.Expiry().Get()
	}

	hostname, err := node.GetFQDN(cfg.BaseDomain)
	if err != nil {
		return nil, err
	}

	// Build the tags slice with in-place deduplication. Tag lists are almost
	// always small (single digits), so a linear membership check avoids the
	// map allocation of a generic Uniq helper.
	requestedTags := node.RequestTagsSlice()
	forcedTags := node.ForcedTags()
	tags := make([]string, 0, requestedTags.Len()+forcedTags.Len())
	for _, tag := range requestedTags.All() {
		if !checker.NodeCanHaveTag(node, tag) {
			continue
		}
		if !slices.Contains(tags, tag) {
			tags = append(tags, tag)
		}
	}
	for _, tag := range forcedTags.All() {
		if !slices.Contains(tags, tag) {
			tags = append(tags, tag)
		}
	}

	routes := primaryRouteFunc(node.ID())
	exitRoutes := node.ExitRoutes()
	// Pre-allocate with exact capacity and avoid aliasing with addrs' backing
	// array, which Prefixes() may return with spare capacity. When everything
	// is empty keep allowed nil to preserve the prior zero-value behaviour.
	var allowed []netip.Prefix
	if total := len(addrs) + len(routes) + len(exitRoutes); total > 0 {
		allowed = make([]netip.Prefix, 0, total)
		allowed = append(allowed, addrs...)
		allowed = append(allowed, routes...)
		allowed = append(allowed, exitRoutes...)
		tsaddr.SortPrefixes(allowed)
	}

	tNode := tailcfg.Node{
		ID:       tailcfg.NodeID(node.ID()), // this is the actual ID
		StableID: node.ID().StableID(),
		Name:     hostname,
		Cap:      capVer,

		User: tailcfg.UserID(node.UserID()),

		Key:       node.NodeKey(),
		KeyExpiry: keyExpiry.UTC(),

		Machine:          node.MachineKey(),
		DiscoKey:         node.DiscoKey(),
		Addresses:        addrs,
		PrimaryRoutes:    routes,
		AllowedIPs:       allowed,
		Endpoints:        node.Endpoints().AsSlice(),
		HomeDERP:         derp,
		LegacyDERPString: legacyDERP,
		Hostinfo:         node.Hostinfo(),
		Created:          node.CreatedAt().UTC(),

		Online: node.IsOnline().Clone(),

		Tags: tags,

		MachineAuthorized: !node.IsExpired(),
		Expired:           node.IsExpired(),
	}

	tNode.CapMap = tailcfg.NodeCapMap{
		tailcfg.CapabilityFileSharing: []tailcfg.RawMessage{},
		tailcfg.CapabilityAdmin:       []tailcfg.RawMessage{},
		tailcfg.CapabilitySSH:         []tailcfg.RawMessage{},
	}

	if cfg.RandomizeClientPort {
		tNode.CapMap[tailcfg.NodeAttrRandomizeClientPort] = []tailcfg.RawMessage{}
	}

	// Set LastSeen only for offline nodes to avoid confusing Tailscale clients
	// during rapid reconnection cycles. Online nodes should not have LastSeen set
	// as this can make clients interpret them as "not online" despite Online=true.
	if node.LastSeen().Valid() && node.IsOnline().Valid() && !node.IsOnline().Get() {
		lastSeen := node.LastSeen().Get()
		tNode.LastSeen = &lastSeen
	}

	return &tNode, nil
}
