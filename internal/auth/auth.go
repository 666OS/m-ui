package auth

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/666OS/m-ui/internal/errs"
)

const (
	SessionCookieName = "m_ui_session"
	SessionTTL        = 24 * time.Hour
)

type Session struct {
	Token     string
	Username  string
	ExpiresAt time.Time
}

type SessionStore struct {
	mu       sync.RWMutex
	sessions map[string]Session
}

func NewSessionStore() *SessionStore {
	return &SessionStore{
		sessions: make(map[string]Session),
	}
}

func (s *SessionStore) Create(username string, now time.Time) (Session, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return Session{}, err
	}
	sess := Session{
		Token:     hex.EncodeToString(b),
		Username:  username,
		ExpiresAt: now.Add(SessionTTL),
	}
	s.mu.Lock()
	s.sessions[sess.Token] = sess
	s.mu.Unlock()
	return sess, nil
}

func (s *SessionStore) Get(token string, now time.Time) (Session, bool) {
	if token == "" {
		return Session{}, false
	}
	s.mu.RLock()
	sess, ok := s.sessions[token]
	s.mu.RUnlock()
	if !ok {
		return Session{}, false
	}
	if now.After(sess.ExpiresAt) {
		s.Delete(token)
		return Session{}, false
	}
	return sess, true
}

func (s *SessionStore) Delete(token string) {
	if token == "" {
		return
	}
	s.mu.Lock()
	delete(s.sessions, token)
	s.mu.Unlock()
}

func (s *SessionStore) DeleteAllExcept(keepToken string) {
	s.mu.Lock()
	for tok := range s.sessions {
		if tok != keepToken {
			delete(s.sessions, tok)
		}
	}
	s.mu.Unlock()
}

func HashPassword(plain string) (string, error) {
	if len(plain) < 8 {
		return "", errs.New(errs.CodeValidationError, "password must be at least 8 characters", "provide a stronger password (8+ characters)", nil)
	}
	h, err := bcrypt.GenerateFromPassword([]byte(plain), bcrypt.DefaultCost)
	if err != nil {
		return "", errs.New(errs.CodeStoreError, "failed to hash password", "retry password update", err)
	}
	return string(h), nil
}

func VerifyPassword(hash, plain string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(plain)) == nil
}

func GenerateInitialPassword() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
