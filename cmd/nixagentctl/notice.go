package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cheirekov/nixagent/cmd/nixagentctl/internal/bip340"
	"github.com/cheirekov/nixagent/internal/channel"
	"github.com/cheirekov/nixagent/internal/files"
)

func relayKey(keys string) (*bip340.Key, error) {
	path := filepath.Join(keys, "nostr.key")
	unlock, err := files.Lock(path + ".lock")
	if err != nil {
		return nil, err
	}
	defer unlock()
	seed, err := os.ReadFile(path)
	if !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return nil, err
		}
		return bip340.New(seed)
	}
	seed = make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	key, err := bip340.New(seed)
	if err != nil {
		return nil, err
	}
	return key, files.Write(path, seed)
}

type event struct {
	ID      string     `json:"id"`
	Pub     string     `json:"pubkey"`
	Created int64      `json:"created_at"`
	Kind    int        `json:"kind"`
	Tags    [][]string `json:"tags"`
	Content string     `json:"content"`
	Sig     string     `json:"sig"`
}

func signedEvent(key *bip340.Key, content string) (event, error) {
	e := event{Pub: hex.EncodeToString(key.Public()), Created: time.Now().Unix(), Kind: channel.Kind, Tags: [][]string{{"d", channel.Tag}}, Content: content}
	// NIP-01 hashes the compact JSON array with literal '<', '>' and '&'.
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode([]any{0, e.Pub, e.Created, e.Kind, e.Tags, content}); err != nil {
		return e, err
	}
	digest := sha256.Sum256(bytes.TrimSuffix(b.Bytes(), []byte("\n")))
	sig, err := key.Sign(digest[:])
	if err != nil {
		return e, err
	}
	e.ID = hex.EncodeToString(digest[:])
	e.Sig = hex.EncodeToString(sig)
	return e, nil
}

func (a app) notice(sources []string, out string) error {
	var key *bip340.Key
	var err error
	for i, s := range sources {
		if addr, ok := strings.CutPrefix(s, channel.Relay); ok {
			if key == nil {
				key, err = relayKey(a.keys)
				if err != nil {
					return err
				}
			}
			pub := hex.EncodeToString(key.Public())
			if !strings.Contains(addr, "/") {
				sources[i] += "/" + pub
			}
			if !strings.HasSuffix(sources[i], "/"+pub) {
				return errors.New("за публикуване е нужен собственият публичен ключ на Nostr")
			}
		}
	}
	c, n, err := a.store.SignNotice(a.keys, sources)
	if err != nil {
		return err
	}
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if out != "" {
		if err := files.Write(out, append(data, '\n')); err != nil {
			return err
		}
	}
	fmt.Printf("Известие %d за %s. Адресите за среща са публични: %s\n", n.Seq, n.Network, strings.Join(n.Peers, ", "))
	var relays []string
	for _, s := range n.Sources {
		addr, ok := strings.CutPrefix(s, channel.Relay)
		if !ok {
			continue
		}
		if key == nil {
			key, err = relayKey(a.keys)
			if err != nil {
				return err
			}
		}
		host, pub, _ := strings.Cut(addr, "/")
		if pub != hex.EncodeToString(key.Public()) {
			return errors.New("известието сочи друг ключ на Nostr, проверете nostr.key и --sources")
		}
		relays = append(relays, host)
	}
	if len(relays) == 0 {
		return nil
	}
	e, err := signedEvent(key, string(data))
	if err != nil {
		return err
	}
	msg, err := json.Marshal([]any{"EVENT", e})
	if err != nil {
		return err
	}
	accepted := false
	for _, host := range relays {
		if err := channel.Publish(a.ctx, http.DefaultClient, host, e.ID, msg); err != nil {
			fmt.Fprintf(os.Stderr, "%s: публикуването не успя: %v\n", host, err)
		} else {
			fmt.Printf("%s: известието е прието.\n", host)
			accepted = true
		}
	}
	if !accepted {
		return errors.New("никой сървър на Nostr не прие известието")
	}
	return nil
}
