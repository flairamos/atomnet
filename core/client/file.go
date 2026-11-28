package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"atomnet/internal/wire"
)

const (
	kindFileOffer = 2
	kindFileGet   = 3
	kindFileChunk = 4
	kindFileDone  = 5

	fileChunkSize = 1000
	fileWindow    = 8
	maxFileSize   = 1 << 30 // 1 GiB
	maxFileName   = 128
	fileRetry     = 500 * time.Millisecond
)

// FileOffer describes an incoming file.
type FileOffer struct {
	ID     uint64
	Name   string
	Size   int64
	Chunk  uint16
	SHA256 [32]byte
}

type sendFileState struct {
	file  *os.File
	size  int64
	chunk int
	done  chan error
}

type recvFileState struct {
	mu sync.Mutex

	id        uint64
	file      *os.File
	tmpPath   string
	finalPath string
	size      int64
	chunk     int
	total     int
	sha       [32]byte
	session   *Session
	client    *Client

	have        []bool
	count       int
	next        int
	outstanding map[uint32]time.Time

	done      chan error
	closed    bool
	cancelled bool
}

func encodeOffer(o FileOffer) []byte {
	name := o.Name
	if len(name) > maxFileName {
		name = name[:maxFileName]
	}
	b := make([]byte, 0, 1+8+8+2+32+1+len(name))
	b = append(b, kindFileOffer)
	b = binary.BigEndian.AppendUint64(b, o.ID)
	b = binary.BigEndian.AppendUint64(b, uint64(o.Size))
	b = binary.BigEndian.AppendUint16(b, o.Chunk)
	b = append(b, o.SHA256[:]...)
	b = append(b, byte(len(name)))
	return append(b, name...)
}

func decodeOffer(b []byte) (FileOffer, error) {
	var o FileOffer
	if len(b) < 1+8+8+2+32+1 {
		return o, errors.New("client: short FILE_OFFER")
	}
	off := 1
	o.ID = binary.BigEndian.Uint64(b[off:])
	off += 8
	o.Size = int64(binary.BigEndian.Uint64(b[off:]))
	off += 8
	o.Chunk = binary.BigEndian.Uint16(b[off:])
	off += 2
	copy(o.SHA256[:], b[off:off+32])
	off += 32
	nameLen := int(b[off])
	off++
	if len(b) < off+nameLen {
		return o, errors.New("client: truncated FILE_OFFER name")
	}
	o.Name = string(b[off : off+nameLen])
	return o, nil
}

func encodeGet(id uint64, index uint32) []byte {
	b := make([]byte, 1+8+4)
	b[0] = kindFileGet
	binary.BigEndian.PutUint64(b[1:], id)
	binary.BigEndian.PutUint32(b[9:], index)
	return b
}

func decodeGet(b []byte) (uint64, uint32, error) {
	if len(b) < 1+8+4 {
		return 0, 0, errors.New("client: short FILE_GET")
	}
	return binary.BigEndian.Uint64(b[1:]), binary.BigEndian.Uint32(b[9:]), nil
}

func encodeChunk(id uint64, index uint32, data []byte) []byte {
	b := make([]byte, 1+8+4+len(data))
	b[0] = kindFileChunk
	binary.BigEndian.PutUint64(b[1:], id)
	binary.BigEndian.PutUint32(b[9:], index)
	copy(b[13:], data)
	return b
}

func decodeChunk(b []byte) (uint64, uint32, []byte, error) {
	if len(b) < 1+8+4 {
		return 0, 0, nil, errors.New("client: short FILE_CHUNK")
	}
	return binary.BigEndian.Uint64(b[1:]), binary.BigEndian.Uint32(b[9:]), b[13:], nil
}

func encodeDone(id uint64) []byte {
	b := make([]byte, 1+8)
	b[0] = kindFileDone
	binary.BigEndian.PutUint64(b[1:], id)
	return b
}

func decodeDone(b []byte) (uint64, error) {
	if len(b) < 1+8 {
		return 0, errors.New("client: short FILE_DONE")
	}
	return binary.BigEndian.Uint64(b[1:]), nil
}

// OnFileOffer registers a callback for incoming file offers. It runs on the
// read loop, so it must not block; start AcceptFile in a goroutine.
func (c *Client) OnFileOffer(fn func(s *Session, offer FileOffer)) {
	c.mu.Lock()
	c.onFileOffer = fn
	c.mu.Unlock()
}

// SendFile offers path and serves chunk requests until the receiver confirms
// completion, the context expires, or the client closes. The receiver sees the
// file's base name.
func (c *Client) SendFile(ctx context.Context, s *Session, path string) (FileOffer, error) {
	return c.SendFileNamed(ctx, s, path, filepath.Base(path))
}

// SendFileNamed is SendFile with an explicit display name.
func (c *Client) SendFileNamed(ctx context.Context, s *Session, path, name string) (FileOffer, error) {
	var offer FileOffer

	if s == nil {
		return offer, errors.New("client: nil session")
	}
	name = filepath.Base(name)
	if name == "" || name == "." || name == string(filepath.Separator) {
		name = filepath.Base(path)
	}
	f, err := os.Open(path)
	if err != nil {
		return offer, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return offer, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return offer, errors.New("client: not a regular file")
	}
	if info.Size() <= 0 || info.Size() > maxFileSize {
		_ = f.Close()
		return offer, fmt.Errorf("client: file size %d is outside 1..%d", info.Size(), maxFileSize)
	}

	digest, err := hashReader(f)
	if err != nil {
		_ = f.Close()
		return offer, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return offer, err
	}

	var idBytes [8]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		_ = f.Close()
		return offer, err
	}
	id := binary.BigEndian.Uint64(idBytes[:])
	if id == 0 {
		id = 1
	}

	offer = FileOffer{
		ID:     id,
		Name:   name,
		Size:   info.Size(),
		Chunk:  fileChunkSize,
		SHA256: digest,
	}
	state := &sendFileState{file: f, size: info.Size(), chunk: fileChunkSize, done: make(chan error, 1)}

	c.filesMu.Lock()
	c.sends[id] = state
	c.filesMu.Unlock()
	defer func() {
		c.filesMu.Lock()
		delete(c.sends, id)
		c.filesMu.Unlock()
		_ = f.Close()
	}()

	if err := c.sendEnvelope(s, encodeOffer(offer)); err != nil {
		return offer, err
	}

	select {
	case err := <-state.done:
		return offer, err
	case <-ctx.Done():
		return offer, ctx.Err()
	case <-c.closed:
		return offer, c.Err()
	}
}

// AcceptFile downloads an offered file to path and verifies its SHA-256.
func (c *Client) AcceptFile(ctx context.Context, s *Session, offer FileOffer, path string) error {
	if s == nil {
		return errors.New("client: nil session")
	}
	if path == "" {
		return errors.New("client: empty destination path")
	}
	if offer.Size <= 0 || offer.Size > maxFileSize {
		return fmt.Errorf("client: refused file size %d", offer.Size)
	}
	chunk := int(offer.Chunk)
	if chunk < 256 || chunk > fileChunkSize {
		return fmt.Errorf("client: refused chunk size %d", offer.Chunk)
	}
	total := int((offer.Size + int64(chunk) - 1) / int64(chunk))
	if total <= 0 {
		return errors.New("client: empty file")
	}

	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	tmpPath := path + ".part"
	f, err := os.Create(tmpPath)
	if err != nil {
		return err
	}

	state := &recvFileState{
		id:          offer.ID,
		file:        f,
		tmpPath:     tmpPath,
		finalPath:   path,
		size:        offer.Size,
		chunk:       chunk,
		total:       total,
		sha:         offer.SHA256,
		session:     s,
		client:      c,
		have:        make([]bool, total),
		outstanding: make(map[uint32]time.Time),
		done:        make(chan error, 1),
	}

	c.filesMu.Lock()
	c.recvs[offer.ID] = state
	c.filesMu.Unlock()
	defer func() {
		c.filesMu.Lock()
		delete(c.recvs, offer.ID)
		c.filesMu.Unlock()
		state.mu.Lock()
		if !state.closed {
			state.cancelled = true
			_ = state.file.Close()
			state.closed = true
		}
		state.mu.Unlock()
		if state.failed() {
			_ = os.Remove(tmpPath)
		}
	}()

	state.mu.Lock()
	c.requestMoreLocked(state)
	state.mu.Unlock()

	ticker := time.NewTicker(fileRetry)
	defer ticker.Stop()

	for {
		select {
		case err := <-state.done:
			return err
		case <-ticker.C:
			state.mu.Lock()
			if !state.closed {
				c.retryLocked(state)
			}
			state.mu.Unlock()
		case <-ctx.Done():
			return ctx.Err()
		case <-c.closed:
			return c.Err()
		}
	}
}

func (s *recvFileState) failed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cancelled
}

func (c *Client) requestMoreLocked(state *recvFileState) {
	for len(state.outstanding) < fileWindow && state.next < state.total {
		idx := state.next
		state.next++
		if state.have[idx] {
			continue
		}
		if _, inflight := state.outstanding[uint32(idx)]; inflight {
			continue
		}
		if err := c.sendEnvelope(state.session, encodeGet(state.id, uint32(idx))); err != nil {
			return
		}
		state.outstanding[uint32(idx)] = time.Now()
	}
}

func (c *Client) retryLocked(state *recvFileState) {
	now := time.Now()
	for idx, at := range state.outstanding {
		if now.Sub(at) < fileRetry {
			continue
		}
		if err := c.sendEnvelope(state.session, encodeGet(state.id, idx)); err != nil {
			return
		}
		state.outstanding[idx] = now
	}
}

func (c *Client) handleFileOffer(s *Session, plaintext []byte) {
	offer, err := decodeOffer(plaintext)
	if err != nil {
		return
	}
	c.mu.Lock()
	cb := c.onFileOffer
	c.mu.Unlock()
	if cb != nil {
		cb(s, offer)
	}
}

func (c *Client) handleFileGet(s *Session, plaintext []byte) {
	fileID, index, err := decodeGet(plaintext)
	if err != nil {
		return
	}
	c.filesMu.Lock()
	state := c.sends[fileID]
	c.filesMu.Unlock()
	if state == nil {
		return
	}

	buf := make([]byte, state.chunk)
	n, err := state.file.ReadAt(buf, int64(index)*int64(state.chunk))
	if err != nil && !errors.Is(err, io.EOF) {
		return
	}
	if n == 0 {
		return
	}
	_ = c.sendEnvelope(s, encodeChunk(fileID, index, buf[:n]))
}

func (c *Client) handleFileChunk(s *Session, plaintext []byte) {
	fileID, index, data, err := decodeChunk(plaintext)
	if err != nil {
		return
	}
	c.filesMu.Lock()
	state := c.recvs[fileID]
	c.filesMu.Unlock()
	if state == nil {
		return
	}

	state.mu.Lock()
	if state.closed || int(index) >= state.total || state.have[index] {
		state.mu.Unlock()
		return
	}
	if _, err := state.file.WriteAt(data, int64(index)*int64(state.chunk)); err != nil {
		state.mu.Unlock()
		return
	}
	state.have[index] = true
	delete(state.outstanding, index)
	state.count++

	if state.count >= state.total {
		state.closed = true
		_ = state.file.Close()
		state.mu.Unlock()
		go c.finishDownload(state)
		return
	}

	c.requestMoreLocked(state)
	state.mu.Unlock()
}

func (c *Client) finishDownload(state *recvFileState) {
	f, err := os.Open(state.tmpPath)
	if err != nil {
		state.done <- err
		return
	}
	digest, err := hashReader(f)
	_ = f.Close()
	if err != nil {
		state.done <- err
		return
	}
	if !bytes.Equal(digest[:], state.sha[:]) {
		state.mu.Lock()
		state.cancelled = true
		state.mu.Unlock()
		state.done <- errors.New("client: sha256 mismatch")
		return
	}
	if err := os.Rename(state.tmpPath, state.finalPath); err != nil {
		state.done <- err
		return
	}
	_ = c.sendEnvelope(state.session, encodeDone(state.id))
	state.done <- nil
}

func (c *Client) handleFileDone(plaintext []byte) {
	fileID, err := decodeDone(plaintext)
	if err != nil {
		return
	}
	c.filesMu.Lock()
	state := c.sends[fileID]
	c.filesMu.Unlock()
	if state == nil {
		return
	}
	select {
	case state.done <- nil:
	default:
	}
}

// sendEnvelope encrypts and sends one application message on a session.
func (c *Client) sendEnvelope(s *Session, plaintext []byte) error {
	seq, ciphertext, err := s.secure.Seal(plaintext)
	if err != nil {
		return err
	}
	packet, err := wire.Build(wire.TypeData, s.routeID, seq, ciphertext)
	if err != nil {
		return err
	}
	return c.link.Send(packet)
}

func hashReader(r io.Reader) ([32]byte, error) {
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return [32]byte{}, err
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}
