package safebrowsing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
)

// listNames are Google's 4-byte hash lists, one per threat type this client warns about
// (https://developers.google.com/safe-browsing/reference/Local.Database, Available Lists).
var listNames = []string{"se-4b", "mw-4b", "uws-4b", "uwsa-4b", "pha-4b"}

const (
	// listTimeout caps one list download, connection included.
	listTimeout = 60 * time.Second
	// limit: a list download is read up to maxListBody bytes, and all lists together hold at most
	// maxListEntries prefixes (4 bytes each, 40 MB). Raise both if Google's lists outgrow them;
	// until then a bigger answer is refused and links are asked one by one as before.
	maxListBody    = 64 << 20
	maxListEntries = 10_000_000
	// maxVersion caps the version token kept per list, since it goes back in the next request URL.
	maxVersion = 4096
	// fullAfterFailures: after this many failed updates in a row, every list is asked in full,
	// in case Google no longer accepts a version held.
	fullAfterFailures = 3
	// minListWait is the shortest gap between downloads, whatever Google asks, so downloads stay
	// at most 288 a day in case they count against the same quota as hashes:search.
	minListWait = 5 * time.Minute
	// listRetry: after a download fails, the next one waits this long, doubling with each failure
	// in a row up to minListWait.
	listRetry = 60 * time.Second
	// maxListAge: lists not updated for this long are not trusted to say "not listed", and links
	// are asked one by one as before.
	maxListAge = time.Hour
	// updateTick is how often Run checks whether an update is due.
	updateTick = 30 * time.Second
)

// localList is one hash list as last received: its sorted prefixes and Google's version token.
type localList struct {
	version  []byte
	prefixes []uint32
}

// Run keeps the local lists up to date until ctx ends. Without it, every link is asked as before.
func (c *Client) Run(ctx context.Context) {
	for {
		if err := c.Update(ctx); err != nil && ctx.Err() == nil {
			log.Printf("safebrowsing: list update: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(updateTick):
		}
	}
}

// Update downloads the lists, or the changes since the last download, when an update is due.
func (c *Client) Update(ctx context.Context) error {
	now := c.now()
	c.mu.Lock()
	if now.Before(c.nextUpdate) {
		c.mu.Unlock()
		return nil
	}
	old := make([]*localList, len(listNames))
	if c.listFailures < fullAfterFailures {
		for i, name := range listNames {
			old[i] = c.lists[name]
		}
	}
	c.mu.Unlock()

	started := time.Now()
	answer, err := c.fetchLists(ctx, old)
	if err == nil && len(answer) != len(listNames) {
		err = fmt.Errorf("%d lists in the answer, want %d", len(answer), len(listNames))
	}
	if err != nil {
		c.mu.Lock()
		c.failedUpdate(now, false)
		c.mu.Unlock()
		return err
	}
	fresh := map[string]*localList{}
	wait := time.Duration(0)
	total := 0
	var failed, sizes []string
	for i, a := range answer {
		name := listNames[i]
		l, err := a.apply(name, old[i])
		if err == nil && total+len(l.prefixes) > maxListEntries {
			err = fmt.Errorf("lists hold more than %d entries together", maxListEntries)
		}
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		total += len(l.prefixes)
		fresh[name] = l
		sizes = append(sizes, fmt.Sprintf("%s %d", name, len(l.prefixes)))
		wait = max(wait, a.wait)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.lists = fresh
	if len(failed) > 0 {
		c.failedUpdate(now, true)
		return fmt.Errorf("lists dropped for a full download: %s", strings.Join(failed, "; "))
	}
	c.listFailures = 0
	c.listsAt = now
	c.nextUpdate = now.Add(max(wait, minListWait))
	log.Printf("safebrowsing: lists updated in %v: %s", time.Since(started).Round(time.Millisecond), strings.Join(sizes, ", "))
	return nil
}

// failedUpdate schedules the download after a failed update. A list that did not check out is
// downloaded in full right away the first time; otherwise the wait is listRetry, doubling with
// each failure in a row up to minListWait. Callers hold c.mu.
func (c *Client) failedUpdate(now time.Time, listDropped bool) {
	if listDropped && c.listFailures == 0 {
		c.nextUpdate = now
	} else {
		c.nextUpdate = now.Add(min(listRetry<<min(c.listFailures, 8), minListWait))
	}
	c.listFailures++
}

// listsFresh reports whether every list is held and was updated within maxListAge. Callers hold c.mu.
func (c *Client) listsFresh(now time.Time) bool {
	return len(c.lists) == len(listNames) && now.Sub(c.listsAt) <= maxListAge
}

// inLists reports whether a hash's 4-byte prefix is in any list. Callers hold c.mu.
func (c *Client) inLists(h [32]byte) bool {
	p := binary.BigEndian.Uint32(h[:4])
	for _, l := range c.lists {
		if _, ok := slices.BinarySearch(l.prefixes, p); ok {
			return true
		}
	}
	return false
}

// listAnswer is one HashList from Google, not yet checked.
type listAnswer struct {
	name      string
	version   []byte
	partial   bool
	additions []uint32
	removals  []uint32
	wait      time.Duration
	checksum  []byte
}

// apply builds the list after this answer: removals by index into the old sorted list, then
// additions. The result must match Google's checksum.
func (a listAnswer) apply(name string, old *localList) (*localList, error) {
	if a.name != name {
		return nil, errors.New("answer is for another list") // the name is not logged: it is outside text
	}
	var prefixes []uint32
	if a.partial {
		if old == nil {
			return nil, errors.New("partial update without a list")
		}
		removed := make([]bool, len(old.prefixes))
		for _, i := range a.removals {
			if uint64(i) >= uint64(len(removed)) {
				return nil, fmt.Errorf("removal index %d beyond %d entries", i, len(removed))
			}
			removed[i] = true
		}
		for i, p := range old.prefixes {
			if !removed[i] {
				prefixes = append(prefixes, p)
			}
		}
	}
	if len(prefixes)+len(a.additions) > maxListEntries {
		return nil, fmt.Errorf("more than %d entries", maxListEntries)
	}
	prefixes = append(prefixes, a.additions...)
	slices.Sort(prefixes)
	prefixes = slices.Compact(prefixes)
	version := a.version
	if len(version) == 0 && old != nil {
		version = old.version
	}
	// Google leaves the checksum out only on a partial update that changes nothing.
	unchanged := a.partial && a.checksum == nil && len(a.additions) == 0 && len(a.removals) == 0
	if !unchanged && !bytes.Equal(a.checksum, checksumOf32(prefixes)) {
		return nil, errors.New("checksum does not match")
	}
	return &localList{version: version, prefixes: prefixes}, nil
}

// checksumOf32 is SHA256 over the sorted prefixes, each as 4 big-endian bytes.
func checksumOf32(prefixes []uint32) []byte {
	h := sha256.New()
	var b [4]byte
	for _, p := range prefixes {
		binary.BigEndian.PutUint32(b[:], p)
		h.Write(b[:])
	}
	return h.Sum(nil)
}

// fetchLists asks hashLists:batchGet for every list, with the version held for each.
func (c *Client) fetchLists(ctx context.Context, old []*localList) ([]listAnswer, error) {
	q := url.Values{"key": {c.key}, "names": listNames}
	var versions []string
	haveVersion := false
	for _, l := range old {
		v := ""
		if l != nil && len(l.version) > 0 {
			v = base64.StdEncoding.EncodeToString(l.version)
			haveVersion = true
		}
		versions = append(versions, v)
	}
	if haveVersion {
		q["version"] = versions
	}
	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/v5/hashLists:batchGet?"+q.Encode(), nil)
	if err != nil {
		return nil, errors.New("build request")
	}
	resp, err := c.listHTTP.Do(req)
	if err != nil {
		return nil, errors.New("no answer") // the error text holds the URL, and the URL holds the key
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxListBody+1))
	if err != nil {
		return nil, errors.New("answer cut off")
	}
	if len(body) > maxListBody {
		return nil, fmt.Errorf("answer over %d bytes", maxListBody)
	}
	return parseBatch(body)
}

// parseBatch reads a BatchGetHashListsResponse: hash_lists = 1. At most one HashList per list asked,
// and at most maxListEntries decoded entries in all, so a hostile answer cannot fill memory.
func parseBatch(b []byte) ([]listAnswer, error) {
	var lists []listAnswer
	budget := maxListEntries
	err := eachField(b, func(num protowire.Number, typ protowire.Type, v []byte, _ uint64) error {
		if num != 1 || typ != protowire.BytesType {
			return nil
		}
		if len(lists) == len(listNames) {
			return fmt.Errorf("more than %d lists in the answer", len(listNames))
		}
		l, err := parseHashList(v, &budget)
		lists = append(lists, l)
		return err
	})
	return lists, err
}

// parseHashList reads a HashList: name = 1, version = 2, partial_update = 3, additions_four_bytes = 4,
// compressed_removals = 5, minimum_wait_duration = 6, sha256_checksum = 7; additions of another
// hash length (9, 10, 11) are refused.
func parseHashList(b []byte, budget *int) (listAnswer, error) {
	var l listAnswer
	err := eachField(b, func(num protowire.Number, typ protowire.Type, v []byte, n uint64) error {
		var err error
		switch {
		case num == 1 && typ == protowire.BytesType:
			l.name = string(v)
		case num == 2 && typ == protowire.BytesType:
			if len(v) > maxVersion {
				return fmt.Errorf("version over %d bytes", maxVersion)
			}
			l.version = slices.Clone(v)
		case num == 3 && typ == protowire.VarintType:
			l.partial = n != 0
		case num == 4 && typ == protowire.BytesType:
			l.additions, err = decodeRice32(v, budget)
		case num == 5 && typ == protowire.BytesType:
			l.removals, err = decodeRice32(v, budget)
		case num == 6 && typ == protowire.BytesType:
			l.wait, err = parseDuration(v)
		case num == 7 && typ == protowire.BytesType:
			l.checksum = slices.Clone(v)
		case num == 9 || num == 10 || num == 11:
			err = fmt.Errorf("hash length field %d, want 4-byte prefixes", num)
		}
		return err
	})
	return l, err
}

// decodeRice32 reads a RiceDeltaEncoded32Bit (first_value = 1, rice_parameter = 2, entries_count = 3,
// encoded_data = 4): the first value, then entries_count gaps, each a unary quotient (ones ended by
// a zero) and rice_parameter remainder bits, read least significant bit first. The entries are
// taken from budget, which they must fit in.
func decodeRice32(b []byte, budget *int) ([]uint32, error) {
	var first, k, count uint64
	var data []byte
	err := eachField(b, func(num protowire.Number, typ protowire.Type, v []byte, n uint64) error {
		switch {
		case num == 1 && typ == protowire.VarintType:
			first = n
		case num == 2 && typ == protowire.VarintType:
			k = n
		case num == 3 && typ == protowire.VarintType:
			count = n
		case num == 4 && typ == protowire.BytesType:
			data = v
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if first > 1<<32-1 || (count > 0 && (k < 1 || k > 31)) {
		return nil, errMalformed
	}
	// Each entry takes at least k+1 bits, so the data bounds the count before anything is allocated.
	if count > uint64(8*len(data))/(k+1) || count+1 > uint64(*budget) {
		return nil, errMalformed
	}
	*budget -= int(count + 1)
	values := make([]uint32, 0, count+1)
	values = append(values, uint32(first))
	bit := 0
	next := func() (uint64, bool) {
		if bit >= 8*len(data) {
			return 0, false
		}
		v := uint64(data[bit/8] >> (bit % 8) & 1)
		bit++
		return v, true
	}
	last := first
	for range count {
		var q uint64
		for {
			v, ok := next()
			if !ok {
				return nil, errMalformed
			}
			if v == 0 {
				break
			}
			if q++; q > 1<<(32-k) {
				return nil, errMalformed // the gap could not fit in 32 bits
			}
		}
		r := uint64(0)
		for j := range k {
			v, ok := next()
			if !ok {
				return nil, errMalformed
			}
			r |= v << j
		}
		last += q<<k | r
		if last > 1<<32-1 {
			return nil, errMalformed
		}
		values = append(values, uint32(last))
	}
	return values, nil
}
