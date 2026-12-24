package controlplane

import (
	"context"
	"errors"
	"net/http"

	"github.com/yuky2020/opensase/pkg/store"
)

// The sign-in settings (OIDC, SAML) take the same conditional requests as the policy. Their
// ETag is a random revision, not a hash: a hash would let a viewer test guesses of the client
// secret, and leaving the secret out would hide a change of it.

const signInChangedMsg = "the sign-in settings changed since they were read; reload them and apply the change again"

// signInChangedError aborts a conditional write. current is the stored revision, empty if
// nothing is configured.
type signInChangedError struct{ current string }

func (signInChangedError) Error() string { return "sign-in settings changed since they were read" }

func revisionETag(revision string) string { return `"` + revision + `"` }

// checkSignInPreconditions applies If-Match and If-None-Match to the stored revision (empty if
// nothing is configured).
func checkSignInPreconditions(r *http.Request, current string) error {
	if want := r.Header.Get("If-Match"); want != "" && (current == "" || (want != "*" && want != revisionETag(current))) {
		return signInChangedError{current}
	}
	if not := r.Header.Get("If-None-Match"); not != "" && current != "" && (not == "*" || not == revisionETag(current)) {
		return signInChangedError{current}
	}
	return nil
}

// writeSignInChanged answers 412 if err comes from checkSignInPreconditions.
func writeSignInChanged(w http.ResponseWriter, err error) bool {
	var ch signInChangedError
	if !errors.As(err, &ch) {
		return false
	}
	if ch.current != "" {
		w.Header().Set("ETag", revisionETag(ch.current))
	}
	writeErr(w, http.StatusPreconditionFailed, signInChangedMsg)
	return true
}

// deleteSignIn deletes the settings, only if they still have the revision in If-Match when the
// request has one. get returns the stored revision, del deletes one revision, delAny whatever
// is stored.
func deleteSignIn(r *http.Request, get func(context.Context) (string, error), del func(ctx context.Context, revision string) error, delAny func(context.Context) error) error {
	if r.Header.Get("If-Match") == "" {
		return delAny(r.Context())
	}
	current, err := get(r.Context())
	if err != nil {
		return err
	}
	if err := checkSignInPreconditions(r, current); err != nil {
		return err
	}
	err = del(r.Context(), current)
	if errors.Is(err, store.ErrNotFound) { // changed or deleted since get
		current, err = get(r.Context())
		if err != nil {
			return err
		}
		return signInChangedError{current}
	}
	return err
}
