package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/netbirdio/netbird/client/embed"
	pb "github.com/netbirdio/netbird/shared/management/proto"
	"google.golang.org/protobuf/proto"
)

// A generation owns the listener, pending requests and established streams.
// A map change closes both ends synchronously, including half-closed streams.
type generation struct {
	policy
	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	sockets map[io.Closer]bool
}

func (g *generation) add(c io.Closer) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ctx.Err() != nil {
		c.Close()
		return false
	}
	g.sockets[c] = true
	return true
}

func (g *generation) remove(c io.Closer) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.sockets, c)
	c.Close()
}

func (g *generation) close() {
	g.cancel()
	g.mu.Lock()
	defer g.mu.Unlock()
	for c := range g.sockets {
		c.Close()
		delete(g.sockets, c)
	}
}

type maps struct {
	mu      sync.Mutex
	local   netip.Addr
	current *generation
	pending *pb.NetworkMap
	ready   chan struct{}
	stopped bool
}

// The engine serializes before/after hooks. A slow consumer may skip
// intermediate maps, but it cannot skip an invalidation.
func (m *maps) before(nm *pb.NetworkMap) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return
	}
	if m.current != nil {
		if proto.Equal(m.current.NetworkMap, nm) {
			return
		}
		m.current.close()
		m.current = nil
	}
	m.pending = proto.CloneOf(nm)
}
func (m *maps) after() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending == nil || m.stopped {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.current = &generation{policy: policy{m.pending, m.local}, ctx: ctx, cancel: cancel, sockets: make(map[io.Closer]bool)}
	m.pending = nil
	select {
	case m.ready <- struct{}{}:
	default:
	}
}
func (m *maps) stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopped = true
	if m.current != nil {
		m.current.close()
	}
}
func (m *maps) get() *generation {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.current
}

type credentials struct {
	ID       string `json:"id"`
	Port     int    `json:"port"`
	Password string `json:"password"`
}

func (g *generation) listen(c *embed.Client) (credentials, error) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil || !g.add(l) {
		return credentials{}, stage("tunnel")
	}
	var key [32]byte
	rand.Read(key[:])
	session := credentials{uuid.NewString(), l.Addr().(*net.TCPAddr).Port, hex.EncodeToString(key[:])}
	go func() {
		slots := make(chan struct{}, 128)
		for {
			client, err := l.Accept()
			if err != nil {
				if g.ctx.Err() == nil {
					fail("tunnel")
				}
				return
			}
			if !g.add(client) {
				return
			}
			select {
			case slots <- struct{}{}:
				go func() {
					defer func() { <-slots }()
					defer g.remove(client)
					g.handle(c, client, session.Password)
				}()
			default:
				g.remove(client)
			}
		}
	}()
	return session, nil
}

func field(r io.Reader) ([]byte, error) {
	var n [1]byte
	if _, err := io.ReadFull(r, n[:]); err != nil || n[0] == 0 {
		return nil, stage("input")
	}
	buf := make([]byte, n[0])
	_, err := io.ReadFull(r, buf)
	return buf, err
}

func authenticate(client net.Conn, pass string) bool {
	var b [1]byte
	if _, err := io.ReadFull(client, b[:]); err != nil || b[0] != 5 {
		return false
	}
	methods, err := field(client)
	if err != nil || !bytes.Contains(methods, []byte{2}) {
		client.Write([]byte{5, 255})
		return false
	}
	if _, err = client.Write([]byte{5, 2}); err != nil {
		return false
	}
	if _, err = io.ReadFull(client, b[:]); err != nil || b[0] != 1 {
		return false
	}
	user, err := field(client)
	if err != nil {
		return false
	}
	password, err := field(client)
	if err != nil || subtle.ConstantTimeCompare(password, []byte(pass)) != 1 || string(user) != "abyss" {
		client.Write([]byte{1, 1})
		return false
	}
	_, err = client.Write([]byte{1, 0})
	return err == nil
}

// Read the complete CONNECT header before any DNS or peer activity.
func request(client net.Conn) (netip.Addr, string, uint16, error) {
	var hdr [4]byte
	var addr netip.Addr
	var name string
	if _, err := io.ReadFull(client, hdr[:]); err != nil || hdr[0] != 5 || hdr[1] != 1 || hdr[2] != 0 {
		return addr, name, 0, stage("input")
	}
	switch hdr[3] {
	case 1:
		var raw [4]byte
		if _, err := io.ReadFull(client, raw[:]); err != nil {
			return addr, name, 0, err
		}
		addr = netip.AddrFrom4(raw)
	case 3:
		raw, err := field(client)
		if err != nil {
			return addr, name, 0, err
		}
		name = canonical(string(raw))
		if ip, err := netip.ParseAddr(name); err == nil {
			addr = ip
		}
	default:
		return addr, name, 0, stage("input")
	}
	var port uint16
	if err := binary.Read(client, binary.BigEndian, &port); err != nil || port == 0 {
		return addr, name, 0, stage("input")
	}
	return addr, name, port, nil
}

func (g *generation) handle(c *embed.Client, client net.Conn, pass string) {
	client.SetDeadline(time.Now().Add(4 * time.Second))
	if !authenticate(client, pass) {
		return
	}
	reply := func(code byte) bool {
		_, err := client.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
		return err == nil
	}
	addr, name, port, err := request(client)
	if err != nil {
		reply(2)
		return
	}
	ctx, cancel := context.WithTimeout(g.ctx, 24*time.Second)
	defer cancel()
	client.SetDeadline(time.Now().Add(24 * time.Second))
	if !addr.IsValid() {
		addr, err = g.lookup(ctx, c, name)
		if err != nil {
			reply(2)
			return
		}
	}
	target := netip.AddrPortFrom(addr, port)
	link, err := g.tcp(target, false)
	if err != nil || link.wait(ctx, c) != nil {
		reply(2)
		return
	}
	remote, err := c.DialContext(ctx, "tcp4", target.String())
	if err != nil {
		reply(5)
		return
	}
	if !g.add(remote) {
		return
	}
	defer g.remove(remote)
	if !reply(0) {
		return
	}
	client.SetDeadline(time.Time{})
	var wg sync.WaitGroup
	for _, pair := range [][2]net.Conn{{client, remote}, {remote, client}} {
		wg.Go(func() {
			dst, src := pair[0], pair[1]
			_, err := io.Copy(dst, src)
			if half, ok := dst.(interface{ CloseWrite() error }); ok && err == nil && half.CloseWrite() == nil {
				return
			}
			dst.Close()
			src.Close()
		})
	}
	wg.Wait()
}
