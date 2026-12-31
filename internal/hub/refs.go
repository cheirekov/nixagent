package hub

import (
	"errors"
	"fmt"
	"strings"
)

// Ref names a machine among all clients, for example acme/office. The ID stays
// the identity, so the name and the client may change later.
func (m Machine) Ref() string {
	if m.Tenant == "" {
		return m.Name
	}
	return m.Tenant + "/" + m.Name
}

// Short is the part of the ID that people compare.
func (m Machine) Short() string { return m.ID[:min(8, len(m.ID))] }

// ParseRef splits client/name. A leading slash means a machine without a client.
func ParseRef(ref string) (tenant, name string, err error) {
	tenant, name, found := strings.Cut(ref, "/")
	if !found {
		tenant, name = "", ref
	}
	if !nameRe.MatchString(name) || tenant != "" && !nameRe.MatchString(tenant) {
		return "", "", errors.New("името е като office или acme/office, с малки латински букви, цифри и тире")
	}
	// It would be read as the ID of a machine.
	if machineID.MatchString(name) {
		return "", "", errors.New("името не може да изглежда като ID на машина")
	}
	return tenant, name, nil
}

// Find accepts an ID, its first eight or more characters, client/name, or a name
// that only one client has.
func (s Store) Find(ref string) (Machine, error) {
	all, err := s.Machines()
	if err != nil {
		return Machine{}, err
	}
	return resolve(all, ref)
}

func resolve(all []Machine, ref string) (Machine, error) {
	var found, prefix []Machine
	tenant, name, exact := strings.Cut(ref, "/")
	for _, m := range all {
		switch {
		case m.ID == ref:
			return m, nil
		case exact && m.Tenant == tenant && m.Name == name, !exact && m.Name == ref:
			found = append(found, m)
		case len(ref) >= 8 && strings.HasPrefix(m.ID, ref):
			prefix = append(prefix, m)
		}
	}
	// A name may look like the start of another machine's ID.
	found = append(found, prefix...)
	switch len(found) {
	case 0:
		return Machine{}, fmt.Errorf("%w: %s", errNoMachine, ref)
	case 1:
		return found[0], nil
	}
	names := []string{}
	for _, m := range found {
		r := m.Ref()
		if m.Tenant == "" {
			r = "/" + r
		}
		names = append(names, r+" ("+m.Short()+")")
	}
	return Machine{}, fmt.Errorf("има няколко машини %s, посочете една от тях: %s", ref, strings.Join(names, ", "))
}

// claim finds the machine an invitation is for or creates it. A short name never
// reaches a machine of a client, because a new invitation can cut it off.
func (s Store) claim(ref, project string) (Machine, error) {
	tenant, name, err := ParseRef(ref)
	if err != nil {
		return Machine{}, err
	}
	m, err := s.Find(ref)
	if err == nil && (m.Tenant != tenant || m.Name != name) {
		return m, fmt.Errorf("вече има %s (%s), напишете цялото име или /%s за машина без клиент", m.Ref(), m.Short(), name)
	}
	if !errors.Is(err, errNoMachine) {
		return m, err
	}
	return s.create(tenant, name, project)
}

// Rename changes the client or the name. The ID, history and access stay.
func (s Store) Rename(id, to string) (Machine, error) {
	tenant, name, err := ParseRef(to)
	if err != nil {
		return Machine{}, err
	}
	return s.Update(id, func(m *Machine) error {
		all, err := s.Machines()
		if err != nil {
			return err
		}
		if err := freeRef(all, m.ID, tenant, name); err != nil {
			return err
		}
		m.Tenant, m.Name = tenant, name
		return nil
	})
}

func freeRef(all []Machine, id, tenant, name string) error {
	for _, other := range all {
		if other.ID != id && other.Tenant == tenant && other.Name == name {
			return fmt.Errorf("вече има %s (%s)", other.Ref(), other.Short())
		}
	}
	return nil
}
