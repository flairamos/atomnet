// Package wire defines the atomnet packet format.
//
// Every packet starts with a fixed 20 byte header. The header is readable by
// relays; the payload of DATA packets is end-to-end encrypted and opaque to
// them.
//
// Layout (big endian):
//
//	0  ver     u8
//	1  type    u8
//	2  flags   u8
//	3  ttl     u8
//	4  id      u64   route/session identifier chosen by the initiator
//	12 seq     u32   per-session sequence number
//	16 reserved u32  must be zero
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"

	"atomnet/internal/id"
)

const (
	// Version is the current wire version.
	Version uint8 = 1
	// HeaderSize is the fixed header length in bytes.
	HeaderSize = 20
	// MaxPacket is the largest datagram we put on the wire. It leaves room
	// for DTLS record overhead inside a 1200 byte MTU.
	MaxPacket = 1200
	// MaxPayload is the largest application payload per packet.
	MaxPayload = MaxPacket - HeaderSize
)

// Type identifies a packet kind.
type Type uint8

const (
	TypeRegister   Type = 0x01
	TypeRegistered Type = 0x02
	TypeKeepalive  Type = 0x03

	TypeLookup   Type = 0x10
	TypeFound    Type = 0x11
	TypeNotFound Type = 0x12

	TypeOpen    Type = 0x20
	TypeOpenAck Type = 0x21
	TypeData    Type = 0x22
	TypeReject  Type = 0x23

	TypePeerAnnounce  Type = 0x30
	TypePeerSyncReq   Type = 0x31
	TypePeerSyncRsp   Type = 0x32
	TypePeerPing      Type = 0x33
	TypePeerPong      Type = 0x34
	TypePeerBye       Type = 0x35
	TypePeerHello     Type = 0x36
	TypePeerRef       Type = 0x37
	TypePeerChallenge Type = 0x38
	TypePeerAuth      Type = 0x39

	TypeFileOffer Type = 0x40
	TypeFileGet   Type = 0x41
	TypeFileChunk Type = 0x42
)

func (t Type) String() string {
	switch t {
	case TypeRegister:
		return "REGISTER"
	case TypeRegistered:
		return "REGISTERED"
	case TypeKeepalive:
		return "KEEPALIVE"
	case TypeLookup:
		return "LOOKUP"
	case TypeFound:
		return "FOUND"
	case TypeNotFound:
		return "NOT_FOUND"
	case TypeOpen:
		return "OPEN"
	case TypeOpenAck:
		return "OPEN_ACK"
	case TypeData:
		return "DATA"
	case TypeReject:
		return "REJECT"
	case TypePeerAnnounce:
		return "PEER_ANNOUNCE"
	case TypePeerSyncReq:
		return "PEER_SYNC_REQ"
	case TypePeerSyncRsp:
		return "PEER_SYNC_RSP"
	case TypePeerPing:
		return "PEER_PING"
	case TypePeerPong:
		return "PEER_PONG"
	case TypePeerBye:
		return "PEER_BYE"
	case TypePeerHello:
		return "PEER_HELLO"
	case TypePeerRef:
		return "PEER_REF"
	case TypePeerChallenge:
		return "PEER_CHALLENGE"
	case TypePeerAuth:
		return "PEER_AUTH"
	case TypeFileOffer:
		return "FILE_OFFER"
	case TypeFileGet:
		return "FILE_GET"
	case TypeFileChunk:
		return "FILE_CHUNK"
	default:
		return fmt.Sprintf("TYPE(0x%02x)", uint8(t))
	}
}

// Header is the fixed portion of every packet.
type Header struct {
	Ver      uint8
	Type     Type
	Flags    uint8
	TTL      uint8
	ID       uint64
	Seq      uint32
	Reserved uint32
}

// MarshalTo writes the header into b, which must be at least HeaderSize long.
func (h Header) MarshalTo(b []byte) {
	b[0] = h.Ver
	b[1] = byte(h.Type)
	b[2] = h.Flags
	b[3] = h.TTL
	binary.BigEndian.PutUint64(b[4:12], h.ID)
	binary.BigEndian.PutUint32(b[12:16], h.Seq)
	binary.BigEndian.PutUint32(b[16:20], h.Reserved)
}

// ParseHeader decodes a header from b.
func ParseHeader(b []byte) (Header, error) {
	var h Header
	if len(b) < HeaderSize {
		return h, errors.New("wire: short packet")
	}
	h.Ver = b[0]
	if h.Ver != Version {
		return h, fmt.Errorf("wire: unsupported version %d", h.Ver)
	}
	h.Type = Type(b[1])
	h.Flags = b[2]
	h.TTL = b[3]
	h.ID = binary.BigEndian.Uint64(b[4:12])
	h.Seq = binary.BigEndian.Uint32(b[12:16])
	h.Reserved = binary.BigEndian.Uint32(b[16:20])
	return h, nil
}

// Build creates a complete packet.
func Build(t Type, routeID uint64, seq uint32, payload []byte) ([]byte, error) {
	return BuildTTL(t, routeID, seq, 0, payload)
}

// BuildTTL creates a complete packet with an explicit hop limit.
func BuildTTL(t Type, routeID uint64, seq uint32, ttl uint8, payload []byte) ([]byte, error) {
	if len(payload) > MaxPayload {
		return nil, fmt.Errorf("wire: payload %d exceeds %d", len(payload), MaxPayload)
	}
	buf := make([]byte, HeaderSize+len(payload))
	h := Header{Ver: Version, Type: t, TTL: ttl, ID: routeID, Seq: seq}
	h.MarshalTo(buf)
	copy(buf[HeaderSize:], payload)
	return buf, nil
}

// Payload returns the payload portion of a packet whose header was parsed.
func Payload(b []byte) []byte {
	if len(b) <= HeaderSize {
		return nil
	}
	return b[HeaderSize:]
}

// Register is sent by a client right after the DTLS handshake. Signature
// proves possession of the Ed25519 key that the device id is derived from.
type Register struct {
	DeviceID [id.Size]byte
	EdPub    [32]byte
	XPub     [32]byte
	TS       int64
	Sig      [64]byte
}

const registerLen = id.Size + 32 + 32 + 8 + 64

// SignedData is the byte string covered by Sig.
func (r *Register) SignedData() []byte {
	b := make([]byte, 0, id.Size+32+32+8)
	b = append(b, r.DeviceID[:]...)
	b = append(b, r.EdPub[:]...)
	b = append(b, r.XPub[:]...)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(r.TS))
	return append(b, ts[:]...)
}

// Marshal encodes the registration payload.
func (r *Register) Marshal() []byte {
	b := make([]byte, registerLen)
	off := 0
	off += copy(b[off:], r.DeviceID[:])
	off += copy(b[off:], r.EdPub[:])
	off += copy(b[off:], r.XPub[:])
	binary.BigEndian.PutUint64(b[off:off+8], uint64(r.TS))
	off += 8
	copy(b[off:], r.Sig[:])
	return b
}

// ParseRegister decodes a registration payload.
func ParseRegister(b []byte) (*Register, error) {
	if len(b) < registerLen {
		return nil, errors.New("wire: short REGISTER")
	}
	r := &Register{}
	off := 0
	off += copy(r.DeviceID[:], b[off:])
	off += copy(r.EdPub[:], b[off:])
	off += copy(r.XPub[:], b[off:])
	r.TS = int64(binary.BigEndian.Uint64(b[off : off+8]))
	off += 8
	copy(r.Sig[:], b[off:])
	return r, nil
}

// Registered is the server's reply to a successful registration.
type Registered struct {
	TTL uint16
}

// Marshal encodes the payload.
func (r Registered) Marshal() []byte {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, r.TTL)
	return b
}

// ParseRegistered decodes the payload.
func ParseRegistered(b []byte) (Registered, error) {
	if len(b) < 2 {
		return Registered{}, errors.New("wire: short REGISTERED")
	}
	return Registered{TTL: binary.BigEndian.Uint16(b)}, nil
}

// Lookup asks whether a device is currently registered.
type Lookup struct {
	Target [id.Size]byte
	Nonce  [8]byte
}

// Marshal encodes the payload.
func (l Lookup) Marshal() []byte {
	b := make([]byte, id.Size+8)
	copy(b, l.Target[:])
	copy(b[id.Size:], l.Nonce[:])
	return b
}

// ParseLookup decodes the payload.
func ParseLookup(b []byte) (Lookup, error) {
	var l Lookup
	if len(b) < id.Size+8 {
		return l, errors.New("wire: short LOOKUP")
	}
	copy(l.Target[:], b[:id.Size])
	copy(l.Nonce[:], b[id.Size:id.Size+8])
	return l, nil
}

// Found answers a LOOKUP for a reachable device.
type Found struct {
	Target  [id.Size]byte
	RelayID [8]byte
	NextHop [8]byte
	Nonce   [8]byte
}

// Marshal encodes the payload.
func (f Found) Marshal() []byte {
	b := make([]byte, id.Size+8+8+8)
	off := copy(b, f.Target[:])
	off += copy(b[off:], f.RelayID[:])
	off += copy(b[off:], f.NextHop[:])
	copy(b[off:], f.Nonce[:])
	return b
}

// ParseFound decodes the payload.
func ParseFound(b []byte) (Found, error) {
	var f Found
	if len(b) < id.Size+24 {
		return f, errors.New("wire: short FOUND")
	}
	off := copy(f.Target[:], b)
	off += copy(f.RelayID[:], b[off:])
	off += copy(f.NextHop[:], b[off:])
	copy(f.Nonce[:], b[off:])
	return f, nil
}

// NotFound answers a LOOKUP for an unknown device.
type NotFound struct {
	Target [id.Size]byte
	Nonce  [8]byte
}

// Marshal encodes the payload.
func (n NotFound) Marshal() []byte {
	b := make([]byte, id.Size+8)
	copy(b, n.Target[:])
	copy(b[id.Size:], n.Nonce[:])
	return b
}

// ParseNotFound decodes the payload.
func ParseNotFound(b []byte) (NotFound, error) {
	var n NotFound
	if len(b) < id.Size+8 {
		return n, errors.New("wire: short NOT_FOUND")
	}
	copy(n.Target[:], b[:id.Size])
	copy(n.Nonce[:], b[id.Size:id.Size+8])
	return n, nil
}

// Open starts an end-to-end session.
//
// The payload carries the initiator's identity and a signature over the whole
// message, because a relay must never be trusted to tell the responder who is
// calling. The body is the first Noise handshake message.
type Open struct {
	From   [id.Size]byte
	EdPub  [32]byte
	Target [id.Size]byte
	Sig    [64]byte
	Body   []byte
}

const openHeaderLen = id.Size + 32 + id.Size + 64

// SignedData is the byte string covered by Sig.
func (o *Open) SignedData() []byte {
	b := make([]byte, 0, openHeaderLen+len(o.Body))
	b = append(b, o.From[:]...)
	b = append(b, o.EdPub[:]...)
	b = append(b, o.Target[:]...)
	b = append(b, o.Body...)
	return b
}

// Marshal encodes the payload.
func (o Open) Marshal() []byte {
	b := make([]byte, openHeaderLen+len(o.Body))
	off := copy(b, o.From[:])
	off += copy(b[off:], o.EdPub[:])
	off += copy(b[off:], o.Target[:])
	off += copy(b[off:], o.Sig[:])
	copy(b[off:], o.Body)
	return b
}

// ParseOpen decodes the payload.
func ParseOpen(b []byte) (Open, error) {
	var o Open
	if len(b) < openHeaderLen {
		return o, errors.New("wire: short OPEN")
	}
	off := copy(o.From[:], b)
	off += copy(o.EdPub[:], b[off:])
	off += copy(o.Target[:], b[off:])
	off += copy(o.Sig[:], b[off:])
	o.Body = b[off:]
	return o, nil
}

// Reject asks the relay to tear a session down.
type Reject struct {
	Reason uint8
}

// Marshal encodes the payload.
func (r Reject) Marshal() []byte { return []byte{r.Reason} }

// ParseReject decodes the payload.
func ParseReject(b []byte) (Reject, error) {
	if len(b) < 1 {
		return Reject{}, errors.New("wire: short REJECT")
	}
	return Reject{Reason: b[0]}, nil
}

const maxAddrLen = 128

func appendString(dst []byte, s string) []byte {
	if len(s) > maxAddrLen {
		s = s[:maxAddrLen]
	}
	dst = append(dst, byte(len(s)))
	return append(dst, s...)
}

func readString(b []byte, off int) (string, int, error) {
	if off >= len(b) {
		return "", off, errors.New("wire: short string")
	}
	n := int(b[off])
	off++
	if off+n > len(b) {
		return "", off, errors.New("wire: truncated string")
	}
	return string(b[off : off+n]), off + n, nil
}

// PeerHello announces a relay's own reachable addresses.
type PeerHello struct {
	DeviceAddr string
	PeerAddr   string
	Epoch      uint64
}

// Marshal encodes the payload.
func (h PeerHello) Marshal() []byte {
	b := make([]byte, 0, 2+maxAddrLen+8)
	b = appendString(b, h.DeviceAddr)
	b = appendString(b, h.PeerAddr)
	var epoch [8]byte
	binary.BigEndian.PutUint64(epoch[:], h.Epoch)
	return append(b, epoch[:]...)
}

// ParsePeerHello decodes the payload.
func ParsePeerHello(b []byte) (PeerHello, error) {
	var h PeerHello
	device, off, err := readString(b, 0)
	if err != nil {
		return h, err
	}
	peer, off, err := readString(b, off)
	if err != nil {
		return h, err
	}
	if off+8 > len(b) {
		return h, errors.New("wire: short PEER_HELLO")
	}
	h.DeviceAddr = device
	h.PeerAddr = peer
	h.Epoch = binary.BigEndian.Uint64(b[off : off+8])
	return h, nil
}

// PeerRef advertises another relay known to the sender.
type PeerRef struct {
	ID         [32]byte
	DeviceAddr string
	PeerAddr   string
	Hops       uint8
}

// Marshal encodes the payload.
func (r PeerRef) Marshal() []byte {
	b := make([]byte, 0, 32+2+maxAddrLen+1)
	b = append(b, r.ID[:]...)
	b = appendString(b, r.DeviceAddr)
	b = appendString(b, r.PeerAddr)
	return append(b, r.Hops)
}

// ParsePeerRef decodes the payload.
func ParsePeerRef(b []byte) (PeerRef, error) {
	var r PeerRef
	if len(b) < 32 {
		return r, errors.New("wire: short PEER_REF")
	}
	copy(r.ID[:], b[:32])
	device, off, err := readString(b, 32)
	if err != nil {
		return r, err
	}
	peer, off, err := readString(b, off)
	if err != nil {
		return r, err
	}
	if off >= len(b) {
		return r, errors.New("wire: short PEER_REF hops")
	}
	r.DeviceAddr = device
	r.PeerAddr = peer
	r.Hops = b[off]
	return r, nil
}

// PeerPing carries a nonce that the peer echoes in PeerPong.
type PeerPing struct{ Nonce uint64 }

// Marshal encodes the payload.
func (p PeerPing) Marshal() []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, p.Nonce)
	return b
}

// ParsePeerPing decodes the payload.
func ParsePeerPing(b []byte) (PeerPing, error) {
	if len(b) < 8 {
		return PeerPing{}, errors.New("wire: short PEER_PING")
	}
	return PeerPing{Nonce: binary.BigEndian.Uint64(b[:8])}, nil
}

// PeerPong answers a ping and reports rough load as 0-100.
type PeerPong struct {
	Nonce uint64
	Load  uint8
}

// Marshal encodes the payload.
func (p PeerPong) Marshal() []byte {
	b := make([]byte, 9)
	binary.BigEndian.PutUint64(b[:8], p.Nonce)
	b[8] = p.Load
	return b
}

// ParsePeerPong decodes the payload.
func ParsePeerPong(b []byte) (PeerPong, error) {
	if len(b) < 9 {
		return PeerPong{}, errors.New("wire: short PEER_PONG")
	}
	return PeerPong{Nonce: binary.BigEndian.Uint64(b[:8]), Load: b[8]}, nil
}

// PeerBye announces a graceful shutdown.
type PeerBye struct{ ID [32]byte }

// Marshal encodes the payload.
func (b PeerBye) Marshal() []byte { return append([]byte(nil), b.ID[:]...) }

// ParsePeerBye decodes the payload.
func ParsePeerBye(b []byte) (PeerBye, error) {
	var bye PeerBye
	if len(b) < 32 {
		return bye, errors.New("wire: short PEER_BYE")
	}
	copy(bye.ID[:], b[:32])
	return bye, nil
}

// PeerChallenge is sent by the accepting relay before it trusts the dialer.
type PeerChallenge struct{ Nonce [8]byte }

// Marshal encodes the payload.
func (c PeerChallenge) Marshal() []byte { return append([]byte(nil), c.Nonce[:]...) }

// ParsePeerChallenge decodes the payload.
func ParsePeerChallenge(b []byte) (PeerChallenge, error) {
	var c PeerChallenge
	if len(b) < 8 {
		return c, errors.New("wire: short PEER_CHALLENGE")
	}
	copy(c.Nonce[:], b[:8])
	return c, nil
}

// PeerAuth proves the dialer holds the certificate private key for its
// configured fingerprint. Cert is a self signed DER certificate.
type PeerAuth struct {
	Cert  []byte
	Nonce [8]byte
	Sig   []byte
}

// Marshal encodes the payload.
func (a PeerAuth) Marshal() []byte {
	b := make([]byte, 0, 2+len(a.Cert)+8+2+len(a.Sig))
	b = binary.BigEndian.AppendUint16(b, uint16(len(a.Cert)))
	b = append(b, a.Cert...)
	b = append(b, a.Nonce[:]...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(a.Sig)))
	return append(b, a.Sig...)
}

// ParsePeerAuth decodes the payload.
func ParsePeerAuth(b []byte) (PeerAuth, error) {
	var a PeerAuth
	if len(b) < 2 {
		return a, errors.New("wire: short PEER_AUTH")
	}
	certLen := int(binary.BigEndian.Uint16(b[:2]))
	off := 2
	if off+certLen+8+2 > len(b) {
		return a, errors.New("wire: truncated PEER_AUTH certificate")
	}
	a.Cert = b[off : off+certLen]
	off += certLen
	copy(a.Nonce[:], b[off:off+8])
	off += 8
	sigLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if off+sigLen > len(b) {
		return a, errors.New("wire: truncated PEER_AUTH signature")
	}
	a.Sig = b[off : off+sigLen]
	return a, nil
}
