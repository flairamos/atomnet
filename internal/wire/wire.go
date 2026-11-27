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

	TypePeerAnnounce Type = 0x30
	TypePeerSyncReq  Type = 0x31
	TypePeerSyncRsp  Type = 0x32
	TypePeerPing     Type = 0x33
	TypePeerPong     Type = 0x34
	TypePeerBye      Type = 0x35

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
	if len(payload) > MaxPayload {
		return nil, fmt.Errorf("wire: payload %d exceeds %d", len(payload), MaxPayload)
	}
	buf := make([]byte, HeaderSize+len(payload))
	h := Header{Ver: Version, Type: t, ID: routeID, Seq: seq}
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
