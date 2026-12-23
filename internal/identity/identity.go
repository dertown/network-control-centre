// Package identity defines the interface to identity providers and directory servers:
// Microsoft Active Directory, FreeIPA, OpenLDAP and other LDAP servers (JumpCloud), Microsoft
// Entra ID, Okta, Keycloak and Google Workspace.
//
// NCC connects to them with a read-only service account, checks the connection on every poll and
// reads the directory (users and groups) so the Identity page can show who exists, who is
// disabled and which groups there are. Providers never write to the directory and never see
// the database; core stores what they return.
package identity

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dertown/network-control-centre/internal/catalog"
)

// Limits on what one read keeps, so a huge directory cannot fill the database.
const (
	MaxUsers  = 10000
	MaxGroups = 5000
)

// User is one account in a directory.
type User struct {
	ID          string   `json:"id"`   // the directory's own id (DN, object id)
	Name        string   `json:"name"` // sign-in name (sAMAccountName, uid, UPN, login)
	DisplayName string   `json:"display_name,omitempty"`
	Email       string   `json:"email,omitempty"`
	Enabled     bool     `json:"enabled"`
	Status      string   `json:"status,omitempty"` // the provider's own word when it has one (SUSPENDED, LOCKED_OUT)
	Groups      []string `json:"groups,omitempty"` // names of groups the user belongs to, when the directory lists them with the user
}

// Group is one group in a directory.
type Group struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Members     int    `json:"members"` // -1 when the provider does not say
}

// Directory is what one read returns.
type Directory struct {
	TakenAt   time.Time `json:"taken_at"`
	Product   string    `json:"product,omitempty"` // e.g. "Active Directory", "Okta"
	Users     []User    `json:"users"`
	Groups    []Group   `json:"groups"`
	Truncated bool      `json:"truncated,omitempty"` // the directory is bigger than the limits
}

// Disabled counts disabled users.
func (d *Directory) Disabled() int {
	n := 0
	for _, u := range d.Users {
		if !u.Enabled {
			n++
		}
	}
	return n
}

// Sort puts users and groups in name order.
func (d *Directory) Sort() {
	sort.Slice(d.Users, func(i, j int) bool { return strings.ToLower(d.Users[i].Name) < strings.ToLower(d.Users[j].Name) })
	sort.Slice(d.Groups, func(i, j int) bool { return strings.ToLower(d.Groups[i].Name) < strings.ToLower(d.Groups[j].Name) })
}

// Target is a configured identity connection.
type Target struct {
	ID      int64
	Name    string
	Kind    string
	Address string
	Options map[string]string
}

// Result is what a test or read reports: a status line, the directory (reads only) and option
// values to save, such as a certificate pinned on first use.
type Result struct {
	Info          string
	Directory     *Directory
	OptionUpdates map[string]string
}

// Provider talks to one kind of directory.
type Provider interface {
	Kind() string
	// Test checks the address and the login without reading the directory (it runs on every poll).
	Test(ctx context.Context, t Target, creds map[string]string) (*Result, error)
	// Read lists users and groups, read-only.
	Read(ctx context.Context, t Target, creds map[string]string) (*Result, error)
}

var (
	mu        sync.RWMutex
	providers = map[string]Provider{}
)

// Register adds a provider and its entries for the Settings wizard (see package catalog).
func Register(p Provider, entries ...catalog.Vendor) {
	mu.Lock()
	providers[p.Kind()] = p
	mu.Unlock()
	for i := range entries {
		entries[i].Groups = []string{catalog.GroupIdentity}
	}
	catalog.Register(p.Kind(), "identity", entries...)
}

// Get returns a registered provider.
func Get(kind string) (Provider, error) {
	mu.RLock()
	defer mu.RUnlock()
	p, ok := providers[kind]
	if !ok {
		return nil, fmt.Errorf("no identity provider %q", kind)
	}
	return p, nil
}

// Kinds lists registered providers.
func Kinds() []string {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]string, 0, len(providers))
	for k := range providers {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Summary is the one-line result shown for a connection, e.g. "Okta · 120 users (3 disabled), 14 groups".
func Summary(d *Directory) string {
	s := fmt.Sprintf("%d users", len(d.Users))
	if n := d.Disabled(); n > 0 {
		s += fmt.Sprintf(" (%d disabled)", n)
	}
	s += fmt.Sprintf(", %d groups", len(d.Groups))
	if d.Truncated {
		s += " (list cut at the limit)"
	}
	if d.Product != "" {
		s = d.Product + " · " + s
	}
	return s
}

// Account is a person a directory has vouched for at sign-in.
type Account struct {
	Name        string // the sign-in name NCC records
	DisplayName string
	Email       string
	Groups      []string // names (and ids, where the directory has them) of the groups the person is in
}

// ErrRejected means the directory does not know the person, the password is wrong or the account
// is disabled. It is not said which, so it can be shown to the person signing in.
var ErrRejected = errors.New("the directory refused that name or password")

// Authenticator is implemented by providers that can check a person's password themselves
// (LDAP directories): the service account finds the person, then NCC binds as them.
type Authenticator interface {
	Authenticate(ctx context.Context, t Target, creds map[string]string, username, password string) (*Account, error)
}
