package directory

import "slices"

// Owners. Applications, service principals and groups have owners: the
// users and service principals allowed to manage them. Armite records
// them and serves them back - Terraform names an owner on everything it
// creates - but does not consult them: there is no Graph permission
// model for an owner to matter in.

// isPrincipal is what may be a group's member: anything but an application.
func isPrincipal(o Object) bool { return o.Kind != KindApplication }

// canOwn is what may be an owner: a user or a service principal.
func canOwn(o Object) bool { return o.Kind == KindUser || o.Kind == KindServicePrincipal }

func hasID(ids []string, id string) bool {
	return slices.ContainsFunc(ids, func(x string) bool { return key(x) == key(id) })
}

// refsLocked checks a list of references given at creation: every id
// must name an existing object that allowed accepts. It returns the
// ids as the objects spell them, each once.
func (s *Store) refsLocked(ids []string, allowed func(Object) bool) ([]string, error) {
	var out []string
	for _, id := range ids {
		o, ok := s.byID[key(id)]
		if !ok || !allowed(o) {
			return nil, ErrNotFound
		}
		if !hasID(out, o.ID) {
			out = append(out, o.ID)
		}
	}
	return out, nil
}

// AddOwner makes ownerID an owner of the object with id.
func (s *Store) AddOwner(id, ownerID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.byID[key(id)]
	if !ok || o.Kind == KindUser {
		return ErrNotFound // users have no owners
	}
	owner, ok := s.byID[key(ownerID)]
	if !ok || !canOwn(owner) {
		return ErrNotFound
	}
	if hasID(o.Owners, owner.ID) {
		return ErrConflict
	}
	o = o.clone()
	o.Owners = append(o.Owners, owner.ID)
	return s.commitLocked(o)
}

// RemoveOwner ends an ownership; ErrNotFound when there is none.
func (s *Store) RemoveOwner(id, ownerID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.byID[key(id)]
	if !ok || !hasID(o.Owners, ownerID) {
		return ErrNotFound
	}
	o = o.clone()
	o.Owners = slices.DeleteFunc(o.Owners, func(x string) bool { return key(x) == key(ownerID) })
	return s.commitLocked(o)
}

// Owners returns an object's owners in the order added, skipping ids
// that no longer name anything. ok is false when there is no such object.
func (s *Store) Owners(id string) (owners []Object, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, found := s.byID[key(id)]
	if !found {
		return nil, false
	}
	owners = make([]Object, 0, len(o.Owners))
	for _, ownerID := range o.Owners {
		if owner, exists := s.byID[key(ownerID)]; exists {
			owners = append(owners, owner.clone())
		}
	}
	return owners, true
}
