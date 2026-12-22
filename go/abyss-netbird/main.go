// Command abyss-netbird runs one private Host session. Only fixed error
// identifiers may cross the pipe. SDK logs are never forwarded.
package main

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"time"

	"github.com/netbirdio/netbird/client/embed"
	"github.com/netbirdio/netbird/client/ssh"
	"github.com/netbirdio/netbird/client/system"
	mgmt "github.com/netbirdio/netbird/shared/management/client"
	pb "github.com/netbirdio/netbird/shared/management/proto"
	"github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type stage string

func (e stage) Error() string { return string(e) }

type event map[string]any

//go:embed LICENSE
var upstreamLicense string

var endpointVersion string
var labOrigin = func(string) bool { return false }

func emit(e event) {
	if json.NewEncoder(os.Stdout).Encode(e) != nil {
		os.Exit(1)
	}
}

func fail(s string) {
	emit(event{"event": "error", "stage": s})
	os.Exit(1)
}

func fingerprint(public string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(public)))[:12] }

// The SDK otherwise treats unknown protocols as plaintext Signal.
func validSignal(host *pb.HostConfig) bool {
	return host.GetUri() != "" && (host.GetProtocol() == pb.HostConfig_HTTPS ||
		host.GetProtocol() == pb.HostConfig_HTTP && labOrigin("http://"+host.GetUri()))
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--license" {
		fmt.Print(upstreamLicense)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--help" {
		fmt.Println("Usage: abyss-netbird <https-management-url> [peer-ipv4:port]\nNetBird client/embed v0.85.2. Supply the device key on private stdin. Keep stdout confidential.")
		return
	}
	logrus.SetOutput(io.Discard)
	log.SetOutput(io.Discard)
	if err := run(os.Args[1:]); err != nil {
		if s, ok := err.(stage); ok {
			fail(string(s))
		}
		fail("tunnel")
	}
}

func run(args []string) error {
	if len(args) < 1 || len(args) > 2 {
		return stage("input")
	}
	base, err := origin(args[0])
	if err != nil {
		return err
	}
	var target netip.AddrPort
	if len(args) == 2 {
		target, err = netip.ParseAddrPort(args[1])
		if err != nil || !target.Addr().Is4() || target.Port() == 0 {
			return stage("input")
		}
	}
	var key wgtypes.Key
	if _, err = io.ReadFull(os.Stdin, key[:]); err != nil {
		return stage("input")
	}
	checks := make(chan struct{}, 1)
	go readControls(checks)
	// Bound the SDK's internal authentication even when it uses its own
	// context. EOF and process exit also close all descriptors during startup.
	watchdog := time.AfterFunc(390*time.Second, func() { fail("timeout") })
	defer watchdog.Stop()
	os.Setenv("NB_DISABLE_NAT_MAPPER", "true")
	public := key.PublicKey().String()
	name := "abyss-" + fingerprint(public)
	mgmt.AbyssMeta = func() *pb.PeerSystemMeta {
		return &pb.PeerSystemMeta{Hostname: name, GoOS: runtime.GOOS, OS: "macOS", NetbirdVersion: "0.85.2", UiVersion: "Abyss/" + endpointVersion}
	}
	port, lazy := 0, false
	client, err := embed.New(embed.Options{
		DeviceName: name, ManagementURL: base.String(), PrivateKey: key.String(),
		LogOutput: io.Discard, WireguardPort: &port, DisableIPv6: true,
		BlockInbound: true, BlockLANAccess: true, LazyConnectionEnabled: &lazy,
	})
	if err != nil {
		return stage("input")
	}
	cfg, err := client.GetConfig()
	if err != nil || cfg.ManagementURL == nil || cfg.ManagementURL.String() != base.String() ||
		cfg.PrivateKey != key.String() || !cfg.DisableDNS || !cfg.DisableServerRoutes ||
		!cfg.BlockInbound || !cfg.BlockLANAccess || cfg.DisableFirewall || cfg.LocalMetricsEnabled ||
		cfg.RemoteJobsAllowed == nil || *cfg.RemoteJobsAllowed ||
		os.Getenv("NB_NETSTACK_SKIP_PROXY") != "true" || os.Getenv("NB_USE_NETSTACK_MODE") != "true" {
		return stage("policy")
	}
	maps := &maps{ready: make(chan struct{}, 1)}
	mgmt.AbyssReject = func(reason string) {
		maps.mu.Lock()
		stopping := maps.stopped
		maps.mu.Unlock()
		if !stopping {
			maps.stop()
			fail(reason)
		}
	}
	mgmt.AbyssBeforeMap = maps.transportMap
	mgmt.AbyssAfterMap = maps.after
	mgmt.AbyssSignal = validSignal
	ctx, cancel := context.WithTimeout(context.Background(), 365*time.Second)
	defer cancel()
	mg, err := mgmt.NewClient(ctx, base.Host, key, base.Scheme == "https", cfg.ManagementAuthKeyOption())
	if err != nil {
		return stage("management")
	}
	pub, err := ssh.GeneratePublicKey([]byte(cfg.SSHKey))
	if err != nil {
		return stage("protocol")
	}
	local, err := register(ctx, mg, base, pub, !target.IsValid())
	mg.Close()
	if err != nil {
		return err
	}
	maps.local = local
	emit(event{"event": "registered", "address": local, "device": fingerprint(public)})
	watchdog.Reset(75 * time.Second)
	start, stop := context.WithTimeout(context.Background(), 35*time.Second)
	defer stop()
	if err = client.Start(start); err != nil {
		return stage("management")
	}
	defer func() {
		maps.stop()
		shutdown, end := context.WithTimeout(context.Background(), 3*time.Second)
		defer end()
		client.Stop(shutdown)
	}()
	st, err := client.Status()
	if err != nil || st.LocalPeerState.PubKey != public {
		return stage("protocol")
	}
	for {
		select {
		case <-maps.ready:
			g := maps.get()
			if g == nil {
				continue
			}
			addr, err := netip.ParsePrefix(g.PeerConfig.GetAddress())
			if err != nil || addr.Addr() != local {
				return stage("protocol")
			}
			watchdog.Stop()
			err = g.serve(client, target, base.Hostname(), checks)
			if g.ctx.Err() == nil {
				return err
			}
			watchdog.Reset(30 * time.Second)
		case <-time.After(30 * time.Second):
			return stage("timeout")
		}
	}
}

func readControls(checks chan<- struct{}) {
	var b [1]byte
	for {
		if _, err := io.ReadFull(os.Stdin, b[:]); err != nil || b[0] != 1 {
			os.Exit(0)
		}
		select {
		case checks <- struct{}{}:
		default:
		}
	}
}

func register(ctx context.Context, mg *mgmt.GrpcClient, base *url.URL, pub []byte, interactive bool) (netip.Addr, error) {
	var reg *pb.LoginResponse
	var err error
	if interactive {
		flow, e := mg.GetPKCEAuthorizationFlow(false)
		if e != nil {
			return netip.Addr{}, stage("management")
		}
		token, e := login(ctx, base, flow.GetProviderConfig())
		if e != nil {
			return netip.Addr{}, e
		}
		reg, err = mg.Register("", token, &system.Info{}, pub, nil)
	} else {
		reg, err = mg.Login(&system.Info{}, pub, nil)
	}
	if err != nil {
		if status.Code(err) == codes.PermissionDenied || status.Code(err) == codes.Unauthenticated {
			return netip.Addr{}, stage("denied")
		}
		return netip.Addr{}, stage("management")
	}
	addr, err := netip.ParsePrefix(reg.GetPeerConfig().GetAddress())
	if err != nil || !addr.Addr().Is4() || !addr.Addr().IsGlobalUnicast() {
		return netip.Addr{}, stage("protocol")
	}
	return addr.Addr(), nil
}
