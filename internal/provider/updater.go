package provider

import (
	"context"
	"fmt"
	"net/netip"
	"sort"

	appconfig "github.com/ikarpovich/ddns-proxy/internal/config"
)

type providerImpl interface {
	Update(ctx context.Context, client appconfig.ClientConfig, ip netip.Addr) error
}

type Updater struct {
	providers map[string]providerImpl
}

func NewUpdater() *Updater {
	providers := map[string]providerImpl{
		"cloudflare":  newCloudflareProvider(),
		"callback":    newCallbackProvider(),
		"alidns":      newAlidnsProvider(),
		"aliesa":      newAliesaProvider(),
		"baiducloud":  newBaiducloudProvider(),
		"dnsla":       newDnslaProvider(),
		"dnspod":      newDnspodProvider(),
		"dynadot":     newDynadotProvider(),
		"dynv6":       newDynv6Provider(),
		"edgeone":     newEdgeOneProvider(),
		"eranet":      newEranetProvider(),
		"gcore":       newGcoreProvider(),
		"godaddy":     newGoDaddyProvider(),
		"huaweicloud": newHuaweicloudProvider(),
		"name_com":    newNameComProvider(),
		"nsone":       newNsoneProvider(),
		"nowcn":       newNowcnProvider(),
		"namesilo":    newNamesiloProvider(),
		"namecheap":   newNamecheapProvider(),
		"rainyun":     newRainyunProvider(),
		"porkbun":     newPorkbunProvider(),
		"spaceship":   newSpaceshipProvider(),
		"tencentcloud": newTencentcloudProvider(),
		"trafficroute": newTrafficrouteProvider(),
		"vercel":      newVercelProvider(),
	}
	return &Updater{providers: providers}
}

func (u *Updater) Update(client appconfig.ClientConfig, ip netip.Addr) error {
	name := sanitizeProviderName(client.Provider)
	impl, ok := u.providers[name]
	if !ok {
		return fmt.Errorf("provider %q is not implemented yet", name)
	}
	return impl.Update(context.Background(), client, ip)
}

func SupportedProviders() []string {
	providers := knownProviders()
	sort.Strings(providers)
	return providers
}
