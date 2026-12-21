package common

import (
	"fmt"
	"strings"

	"github.com/metacubex/mihomo/component/geodata"
	_ "github.com/metacubex/mihomo/component/geodata/memconservative"
	"github.com/metacubex/mihomo/component/geodata/router"
	_ "github.com/metacubex/mihomo/component/geodata/standard"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

type GEOSITE struct {
	Base
	country    string
	adapter    string
	recodeSize int
}

func (gs *GEOSITE) RuleType() C.RuleType {
	return C.GEOSITE
}

func (gs *GEOSITE) Match(metadata *C.Metadata, helper C.RuleMatchHelper) (bool, string) {
	domain := strings.ToLower(metadata.RuleHost())
	return gs.MatchDomain(domain), gs.adapter
}

// MatchDomain implements C.DomainMatcher
func (gs *GEOSITE) MatchDomain(domain string) bool {
	if len(domain) == 0 {
		return false
	}
	matcher, err := gs.GetDomainMatcher()
	if err != nil {
		return false
	}
	return matcher.ApplyDomain(domain)
}

func (gs *GEOSITE) Adapter() string {
	return gs.adapter
}

func (gs *GEOSITE) Payload() string {
	return gs.country
}

func (gs *GEOSITE) GetDomainMatcher() (router.DomainMatcher, error) {
	matcher, err := geodata.LoadGeoSiteMatcher(gs.country)
	if err != nil {
		return nil, fmt.Errorf("load GeoSite data error, %w", err)
	}
	return matcher, nil
}

// Snapshot pins the immutable domain matcher for a complete routing decision.
// Clearing the global geodata cache only affects subsequently created snapshots.
// A load failure is returned to the caller instead of being treated as a miss.
func (gs *GEOSITE) Snapshot() (C.Rule, error) {
	matcher, err := gs.GetDomainMatcher()
	if err != nil {
		return nil, err
	}
	return &geositeSnapshot{GEOSITE: gs, matcher: matcher}, nil
}

type geositeSnapshot struct {
	*GEOSITE
	matcher router.DomainMatcher
}

func (gs *geositeSnapshot) Match(metadata *C.Metadata, helper C.RuleMatchHelper) (bool, string) {
	return gs.MatchDomain(metadata.RuleHost()), gs.adapter
}

func (gs *geositeSnapshot) MatchDomain(domain string) bool {
	return domain != "" && gs.matcher.ApplyDomain(domain)
}

func (gs *geositeSnapshot) GetDomainMatcher() (router.DomainMatcher, error) { return gs.matcher, nil }
func (gs *geositeSnapshot) GetRecodeSize() int                              { return gs.matcher.Count() }

func (gs *GEOSITE) GetRecodeSize() int {
	if matcher, err := gs.GetDomainMatcher(); err == nil {
		return matcher.Count()
	}
	return 0
}

func NewGEOSITE(country string, adapter string) (*GEOSITE, error) {
	if err := geodata.InitGeoSite(); err != nil {
		log.Errorln("can't initial GeoSite: %s", err)
		return nil, err
	}

	geoSite := &GEOSITE{
		Base:    Base{},
		country: country,
		adapter: adapter,
	}

	matcher, err := geoSite.GetDomainMatcher() // test load
	if err != nil {
		return nil, err
	}

	log.Infoln("Finished initial GeoSite rule %s => %s, records: %d", country, adapter, matcher.Count())

	return geoSite, nil
}

var _ C.Rule = (*GEOSITE)(nil)
