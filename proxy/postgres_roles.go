package proxy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// PostgresBranchRoles limits the roles that clients may use on one Neon branch.
type PostgresBranchRoles struct {
	// Branch is the Neon branch ID, such as "br-cool-darkness-123456".
	Branch string `yaml:"branch"`
	// Roles lists the allowed roles. Names match exactly, including case.
	Roles []string `yaml:"roles"`
	// LogOnly records a role that is not allowed and lets it connect.
	LogOnly bool `yaml:"log_only,omitempty"`
}

// ValidatePostgresBranchRoles rejects a rule without a branch ID or roles, and
// two rules for one branch.
func ValidatePostgresBranchRoles(rules []PostgresBranchRoles) error {
	seen := make(map[string]bool, len(rules))
	for _, rule := range rules {
		// A branch name in place of an ID would match no endpoint, and the rule
		// would silently limit nothing.
		if !strings.HasPrefix(rule.Branch, "br-") || strings.TrimSpace(rule.Branch) != rule.Branch {
			return fmt.Errorf("branch_roles: branch %q is not a Neon branch ID (br-...)", rule.Branch)
		}
		if seen[rule.Branch] {
			return fmt.Errorf("branch_roles: duplicate branch %q", rule.Branch)
		}
		seen[rule.Branch] = true
		if len(rule.Roles) == 0 || slices.Contains(rule.Roles, "") {
			return fmt.Errorf("branch_roles: branch %q: roles must list at least one role and no empty names", rule.Branch)
		}
	}
	return nil
}

// PostgresBranchResolver is a PostgresCredentialResolver for hosts that belong
// to a database branch.
type PostgresBranchResolver interface {
	PostgresCredentialResolver
	// ResolvePasswordOnBranch is ResolvePassword with a check of the branch the
	// password is for. It calls allow before it returns or looks up a password,
	// with an empty branchID when it cannot determine the branch, and returns
	// an error that wraps any error from allow.
	ResolvePasswordOnBranch(ctx context.Context, host, user, database string, allow func(branchID string) error) (string, error)
}

// roleLimitedResolver applies branch role rules to a PostgresBranchResolver.
type roleLimitedResolver struct {
	PostgresBranchResolver
	rules []PostgresBranchRoles
}

// NewRoleLimitedPostgresResolver returns a resolver that refuses a role that
// rules do not allow on the branch of the host, before any password lookup. A
// branch without a rule has no limit. If the branch cannot be determined, the
// role is refused unless every rule is LogOnly.
func NewRoleLimitedPostgresResolver(r PostgresBranchResolver, rules []PostgresBranchRoles) (PostgresCredentialResolver, error) {
	if err := ValidatePostgresBranchRoles(rules); err != nil {
		return nil, err
	}
	return &roleLimitedResolver{PostgresBranchResolver: r, rules: rules}, nil
}

// ResolvePassword implements PostgresCredentialResolver.
func (r *roleLimitedResolver) ResolvePassword(ctx context.Context, host, user, database string) (string, error) {
	password, _, err := r.resolveForRoles(ctx, host, user, database, []string{user})
	return password, err
}

// resolveForRoles resolves the password of user when every one of roles is
// allowed. The returned roleError is a violation of a LogOnly rule.
func (r *roleLimitedResolver) resolveForRoles(ctx context.Context, host, user, database string, roles []string) (string, *roleError, error) {
	var observed *roleError
	password, err := r.ResolvePasswordOnBranch(ctx, host, user, database, func(branchID string) error {
		violation, enforce := r.check(branchID, roles)
		if enforce {
			return violation
		}
		observed = violation
		return nil
	})
	return password, observed, err
}

// check returns the first of roles that the rule for branchID does not allow,
// and whether to refuse it. An empty branchID is an unknown branch.
func (r *roleLimitedResolver) check(branchID string, roles []string) (violation *roleError, enforce bool) {
	if branchID == "" {
		enforce = slices.ContainsFunc(r.rules, func(rule PostgresBranchRoles) bool { return !rule.LogOnly })
		return &roleError{role: roles[0]}, enforce
	}
	for _, rule := range r.rules {
		if rule.Branch != branchID {
			continue
		}
		for _, role := range roles {
			if !slices.Contains(rule.Roles, role) {
				return &roleError{role: role, branch: branchID}, !rule.LogOnly
			}
		}
	}
	return nil, false
}

// roleError reports a role that a branch rule does not allow.
type roleError struct {
	role   string
	branch string // empty when the branch is unknown
}

func (e *roleError) Error() string {
	if e.branch == "" {
		return e.clientMessage()
	}
	return fmt.Sprintf("role %q is not allowed on branch %q", e.role, e.branch)
}

// clientMessage is Error without the branch ID.
func (e *roleError) clientMessage() string {
	if e.branch == "" {
		return fmt.Sprintf("role %q is not allowed: cannot determine the branch of this host", e.role)
	}
	return fmt.Sprintf("role %q is not allowed for this branch", e.role)
}

// startupRoles returns the roles that a connection asks for: its user, and any
// role that a startup parameter would switch the session to. Postgres matches
// setting names without regard to case.
func startupRoles(user string, params map[string]string) []string {
	roles := []string{user}
	for name, value := range params {
		if strings.EqualFold(name, "role") || strings.EqualFold(name, "session_authorization") {
			roles = append(roles, value)
		}
	}
	return roles
}

// resolvePostgresPassword resolves the upstream password and applies the role
// rules of resolver, if it has any.
func resolvePostgresPassword(ctx context.Context, resolver PostgresCredentialResolver, host, user, database string, startupParams map[string]string) (string, *roleError, error) {
	if limited, ok := resolver.(*roleLimitedResolver); ok {
		return limited.resolveForRoles(ctx, host, user, database, startupRoles(user, startupParams))
	}
	password, err := resolver.ResolvePassword(ctx, host, user, database)
	return password, nil, err
}

// asRoleError returns the roleError in err's chain, or nil.
func asRoleError(err error) *roleError {
	var re *roleError
	errors.As(err, &re)
	return re
}
