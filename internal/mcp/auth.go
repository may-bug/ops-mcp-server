package mcp

import (
	"net/http"
	"strings"
)

// AuthMiddleware returns an HTTP middleware that validates Bearer or X-Auth tokens.
func AuthMiddleware(enabled bool, token string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !enabled {
				next.ServeHTTP(w, r)
				return
			}
			if token == "" {
				http.Error(w, `{"error":"unauthorized","reason":"server misconfigured: auth enabled but no token set"}`, http.StatusUnauthorized)
				return
			}

			// Try Authorization: Bearer first (client direct access)
			authHeader := r.Header.Get("Authorization")
			if authHeader != "" {
				parts := strings.SplitN(authHeader, " ", 2)
				if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
					if parts[1] == token {
						next.ServeHTTP(w, r)
						return
					}
					http.Error(w, `{"error":"unauthorized","reason":"invalid token"}`, http.StatusUnauthorized)
					return
				}
				http.Error(w, `{"error":"unauthorized","reason":"invalid Authorization format"}`, http.StatusUnauthorized)
				return
			}

			// Fallback to X-Auth header (gateway → server proxy calls)
			xAuth := r.Header.Get("X-Auth")
			if xAuth != "" {
				if xAuth == token {
					next.ServeHTTP(w, r)
					return
				}
				http.Error(w, `{"error":"unauthorized","reason":"invalid X-Auth token"}`, http.StatusUnauthorized)
				return
			}

			http.Error(w, `{"error":"unauthorized","reason":"missing Authentication or X-Auth header"}`, http.StatusUnauthorized)
		})
	}
}
