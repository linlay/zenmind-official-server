package auth

import (
	"context"
	"strings"
	"sync"
	"time"
)

type memoryStore struct {
	mu        sync.Mutex
	nextID    int64
	users     map[int64]User
	local     map[string]int64
	google    map[string]int64
	authentik map[string]int64
	email     map[string]int64
	tickets   map[string]desktopSsoTicketRecord
	grants    map[string]gatewayCodeRecord
	sessions  map[string]sessionRecord
	oauth     map[string]oauthRequestRecord
	logins    []LoginLog
	codes     []emailCodeRecord
	stats     map[string]int64
	events    []DownloadEvent
}

type sessionRecord struct {
	userID    int64
	csrfToken string
	startedAt time.Time
	expiresAt time.Time
	revoked   bool
}

type oauthRequestRecord struct {
	request    OAuthRequest
	consumedAt *time.Time
}

type desktopSsoTicketRecord struct {
	userID     int64
	expiresAt  time.Time
	consumedAt *time.Time
}

type gatewayCodeRecord struct {
	sessionHash string
	clientID    string
	redirectURI string
	challenge   string
	expiresAt   time.Time
	consumed    bool
}

type emailCodeRecord struct {
	email      string
	codeHash   string
	expiresAt  time.Time
	consumedAt *time.Time
}

func newMemoryStore() *memoryStore {
	return &memoryStore{
		nextID:    1,
		users:     map[int64]User{},
		local:     map[string]int64{},
		google:    map[string]int64{},
		authentik: map[string]int64{},
		email:     map[string]int64{},
		tickets:   map[string]desktopSsoTicketRecord{},
		grants:    map[string]gatewayCodeRecord{},
		sessions:  map[string]sessionRecord{},
		oauth:     map[string]oauthRequestRecord{},
		stats:     map[string]int64{},
	}
}

func (s *memoryStore) EnsureSchema(context.Context) error {
	return nil
}

func (s *memoryStore) EnsureAdmin(_ context.Context, email, passwordHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	email = normalizeEmail(email)
	if _, exists := s.local[email]; exists {
		return nil
	}
	user := User{
		ID:           s.nextID,
		Email:        email,
		DisplayName:  email,
		AuthProvider: "local",
		AuthSub:      email,
		PasswordHash: passwordHash,
		Role:         "admin",
		Enabled:      true,
	}
	s.nextID++
	s.users[user.ID] = user
	s.local[email] = user.ID
	return nil
}

func (s *memoryStore) FindLocalUserByEmail(_ context.Context, email string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	userID, ok := s.local[normalizeEmail(email)]
	if !ok {
		return User{}, ErrNotFound
	}
	return s.users[userID], nil
}

func (s *memoryStore) FindUserBySession(_ context.Context, tokenHash string, now time.Time) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	session, ok := s.sessions[tokenHash]
	if !ok || session.revoked || !session.expiresAt.After(now) {
		return User{}, ErrNotFound
	}
	user, ok := s.users[session.userID]
	if !ok {
		return User{}, ErrNotFound
	}
	if !user.Enabled {
		return User{}, ErrDisabledUser
	}
	return user, nil
}

func (s *memoryStore) UpsertGoogleUser(_ context.Context, identity GoogleIdentity, _ string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	subject := strings.TrimSpace(identity.Subject)
	email := normalizeEmail(identity.Email)
	if subject == "" || !identity.EmailVerified || !validEmail(email) {
		return User{}, ErrNotFound
	}

	userID, exists := s.google[subject]
	if !exists {
		userID = s.userIDByEmail(email)
		if userID == 0 {
			userID = s.nextID
			s.nextID++
		}
		s.google[subject] = userID
	}

	displayName := identity.Name
	if displayName == "" {
		displayName = email
	}
	user := s.users[userID]
	user.ID = userID
	user.Email = email
	user.DisplayName = displayName
	user.AvatarURL = identity.Picture
	user.AuthProvider = "google"
	user.AuthSub = subject
	if !exists || user.Role == "" {
		user.Role = "user"
	}
	if !exists {
		user.Enabled = true
	}
	s.users[userID] = user
	return user, nil
}

func (s *memoryStore) UpsertAuthentikUser(_ context.Context, identity AuthentikIdentity, _ string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	subject := strings.TrimSpace(identity.Subject)
	email := normalizeEmail(identity.Email)
	if subject == "" || !validEmail(email) {
		return User{}, ErrNotFound
	}

	userID, exists := s.authentik[subject]
	if !exists {
		userID = s.nextID
		s.nextID++
		s.authentik[subject] = userID
	}

	displayName := strings.TrimSpace(identity.Name)
	if displayName == "" {
		displayName = strings.TrimSpace(identity.Username)
	}
	if displayName == "" {
		displayName = email
	}
	user := s.users[userID]
	user.ID = userID
	user.Email = email
	user.DisplayName = displayName
	user.AvatarURL = strings.TrimSpace(identity.Picture)
	user.AuthProvider = "authentik"
	user.AuthSub = subject
	if !exists || user.Role == "" {
		user.Role = "user"
	}
	if !exists {
		user.Enabled = true
	}
	s.users[userID] = user
	return user, nil
}

func (s *memoryStore) UpsertEmailCodeUser(_ context.Context, email, _ string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	email = normalizeEmail(email)
	userID, exists := s.email[email]
	if !exists {
		userID = s.userIDByEmail(email)
		if userID == 0 {
			userID = s.nextID
			s.nextID++
		}
		s.email[email] = userID
	}

	user := s.users[userID]
	user.ID = userID
	user.Email = email
	if strings.TrimSpace(user.DisplayName) == "" {
		user.DisplayName = email
	}
	if user.AuthProvider == "" {
		user.AuthProvider = "email_code"
		user.AuthSub = email
	}
	if user.Role == "" {
		user.Role = "user"
	}
	if !exists && !user.Enabled {
		user.Enabled = true
	}
	s.users[userID] = user
	return user, nil
}

func (s *memoryStore) userIDByEmail(email string) int64 {
	for userID, user := range s.users {
		if normalizeEmail(user.Email) == email {
			return userID
		}
	}
	return 0
}

func (s *memoryStore) SaveEmailCode(_ context.Context, email, codeHash string, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.codes = append(s.codes, emailCodeRecord{
		email:     normalizeEmail(email),
		codeHash:  codeHash,
		expiresAt: expiresAt,
	})
	return nil
}

func (s *memoryStore) ConsumeEmailCode(_ context.Context, email, codeHash string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	email = normalizeEmail(email)
	for i := len(s.codes) - 1; i >= 0; i-- {
		code := s.codes[i]
		if code.email != email || code.consumedAt != nil {
			continue
		}
		if !code.expiresAt.After(now) || code.codeHash != codeHash {
			return ErrNotFound
		}
		consumedAt := now
		s.codes[i].consumedAt = &consumedAt
		return nil
	}
	return ErrNotFound
}

func (s *memoryStore) SaveOAuthRequest(_ context.Context, stateHash string, request OAuthRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.oauth[stateHash] = oauthRequestRecord{request: request}
	return nil
}

func (s *memoryStore) ConsumeOAuthRequest(_ context.Context, stateHash string, now time.Time) (OAuthRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.oauth[stateHash]
	if !ok || record.consumedAt != nil || !record.request.ExpiresAt.After(now) {
		return OAuthRequest{}, ErrNotFound
	}
	consumedAt := now
	record.consumedAt = &consumedAt
	s.oauth[stateHash] = record
	return record.request, nil
}

func (s *memoryStore) CreateSession(_ context.Context, userID int64, tokenHash, csrfToken string, expiresAt time.Time, _, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.sessions[tokenHash] = sessionRecord{userID: userID, csrfToken: csrfToken, expiresAt: expiresAt, startedAt: time.Now().UTC()}
	return nil
}

func (s *memoryStore) FindSessionCSRF(_ context.Context, tokenHash string, now time.Time) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[tokenHash]
	if !ok || session.revoked || !session.expiresAt.After(now) || session.csrfToken == "" {
		return "", ErrNotFound
	}
	return session.csrfToken, nil
}

func (s *memoryStore) FindSessionStartedAt(_ context.Context, tokenHash string, now time.Time) (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[tokenHash]
	if !ok || session.revoked || !session.expiresAt.After(now) || session.startedAt.IsZero() {
		return time.Time{}, ErrNotFound
	}
	return session.startedAt, nil
}

func (s *memoryStore) RevokeSession(_ context.Context, tokenHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	session, ok := s.sessions[tokenHash]
	if ok {
		session.revoked = true
		s.sessions[tokenHash] = session
		for hash, code := range s.grants {
			if code.sessionHash == tokenHash {
				delete(s.grants, hash)
			}
		}
	}
	return nil
}

func (s *memoryStore) SaveDesktopSsoTicket(_ context.Context, userID int64, ticketHash string, expiresAt time.Time, _, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.tickets[ticketHash] = desktopSsoTicketRecord{
		userID:    userID,
		expiresAt: expiresAt,
	}
	return nil
}

func (s *memoryStore) ConsumeDesktopSsoTicket(_ context.Context, ticketHash string, now time.Time) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ticket, ok := s.tickets[ticketHash]
	if !ok || ticket.consumedAt != nil || !ticket.expiresAt.After(now) {
		return User{}, ErrNotFound
	}
	consumedAt := now
	ticket.consumedAt = &consumedAt
	s.tickets[ticketHash] = ticket

	user, ok := s.users[ticket.userID]
	if !ok {
		return User{}, ErrNotFound
	}
	if !user.Enabled {
		return user, ErrDisabledUser
	}
	return user, nil
}

func (s *memoryStore) SaveGatewayCode(_ context.Context, codeHash, sessionHash, clientID, redirectURI, challenge string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for hash, code := range s.grants {
		if !code.expiresAt.After(now) {
			delete(s.grants, hash)
		}
	}
	if session, ok := s.sessions[sessionHash]; !ok || session.revoked {
		return ErrNotFound
	}
	s.grants[codeHash] = gatewayCodeRecord{
		sessionHash: sessionHash, clientID: clientID, redirectURI: redirectURI, challenge: challenge,
		expiresAt: now.Add(gatewayProofTTL),
	}
	return nil
}

func (s *memoryStore) ConsumeGatewayCode(_ context.Context, codeHash, clientID, redirectURI, challenge string, now time.Time) (int64, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	code, ok := s.grants[codeHash]
	session := s.sessions[code.sessionHash]
	if !ok || code.consumed || !code.expiresAt.After(now) ||
		code.clientID != clientID || code.redirectURI != redirectURI || code.challenge != challenge ||
		session.revoked || !session.expiresAt.After(now) || !s.users[session.userID].Enabled {
		return 0, "", ErrNotFound
	}
	code.consumed = true
	s.grants[codeHash] = code
	return session.userID, code.sessionHash, nil
}

func (s *memoryStore) GatewaySessionActive(_ context.Context, userID int64, sessionHash string, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[sessionHash]
	return ok && session.userID == userID && !session.revoked && session.expiresAt.After(now) && s.users[userID].Enabled, nil
}

func (s *memoryStore) TouchLastLogin(_ context.Context, userID int64, loggedInAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	user, ok := s.users[userID]
	if !ok {
		return ErrNotFound
	}
	user.LastLoginAt = &loggedInAt
	s.users[userID] = user
	return nil
}

func (s *memoryStore) RecordLogin(_ context.Context, entry LoginLog) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.logins = append(s.logins, entry)
	return nil
}

func (s *memoryStore) ListDownloadStats(context.Context) ([]DownloadStat, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	stats := make([]DownloadStat, 0, len(s.stats))
	for key, total := range s.stats {
		stats = append(stats, DownloadStat{InstallerKey: key, Total: total})
	}
	return stats, nil
}

func (s *memoryStore) RecordDownloadEvent(_ context.Context, event DownloadEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	event.ID = int64(len(s.events) + 1)
	s.events = append(s.events, DownloadEvent{
		ID:             event.ID,
		InstallerKey:   event.InstallerKey,
		Version:        event.Version,
		ClientIP:       event.ClientIP,
		RemoteAddr:     event.RemoteAddr,
		XForwardedFor:  event.XForwardedFor,
		XRealIP:        event.XRealIP,
		UserAgent:      event.UserAgent,
		Referer:        event.Referer,
		AcceptLanguage: event.AcceptLanguage,
		DownloadedAt:   event.DownloadedAt,
	})
	s.stats[event.InstallerKey]++
	return nil
}
