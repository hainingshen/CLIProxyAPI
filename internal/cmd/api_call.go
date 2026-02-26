package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v6/internal/auth/antigravity"
	"github.com/router-for-me/CLIProxyAPI/v6/internal/auth/gemini"
	"github.com/router-for-me/CLIProxyAPI/v6/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v6/internal/util"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v6/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v6/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// DoAPICall executes a generic HTTP request using stored authentication credentials.
func DoAPICall(cfg *config.Config, method, urlStr, authID, headerStr, dataStr string) error {
	ctx := context.Background()

	store := sdkAuth.GetTokenStore()
	if dirSetter, ok := store.(interface{ SetBaseDir(string) }); ok {
		dirSetter.SetBaseDir(cfg.AuthDir)
	}

	// 1. Find the auth record
	var auth *coreauth.Auth
	auths, err := store.List(ctx)
	if err != nil {
		return fmt.Errorf("failed to list credentials: %w", err)
	}

	if authID != "" {
		// Try by ID first
		for _, a := range auths {
			if a.ID == authID {
				auth = a
				break
			}
		}
		if auth == nil {
			// Try by Label or Email or FileName
			for _, a := range auths {
				if strings.EqualFold(a.Label, authID) ||
					strings.EqualFold(a.FileName, authID) ||
					strings.EqualFold(authEmail(a), authID) {
					auth = a
					break
				}
			}
		}
		if auth == nil {
			return fmt.Errorf("auth credential not found: %s", authID)
		}
	} else if len(auths) > 0 {
		return fmt.Errorf("auth ID is required. Use --auth <id/email/label>")
	} else {
		return fmt.Errorf("no credentials found")
	}

	// 2. Resolve token (refresh if needed)
	token, err := resolveTokenForAuth(ctx, cfg, auth, store)
	if err != nil {
		return fmt.Errorf("failed to resolve token: %w", err)
	}

	// 3. Prepare request
	var body io.Reader
	if dataStr != "" {
		body = strings.NewReader(dataStr)
	}

	req, err := http.NewRequestWithContext(ctx, method, urlStr, body)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	// 4. Set headers
	if headerStr != "" {
		var headers map[string]string
		if err := json.Unmarshal([]byte(headerStr), &headers); err != nil {
			// Try parsing key:value format if JSON fails
			// This is fragile but kept for basic convenience as discussed.
			headers = make(map[string]string)
			parts := strings.Split(headerStr, ",")
			for _, part := range parts {
				kv := strings.SplitN(part, ":", 2)
				if len(kv) == 2 {
					key := strings.TrimSpace(kv[0])
					val := strings.TrimSpace(kv[1])
					if key != "" {
						headers[key] = val
					}
				}
			}
			if len(headers) == 0 {
				log.Warnf("Failed to parse headers as JSON or key:value pairs: %v", err)
			}
		}

		for k, v := range headers {
			if strings.Contains(v, "$TOKEN$") {
				if token == "" {
					return fmt.Errorf("header %s requires token, but no token available for auth %s", k, authID)
				}
				v = strings.ReplaceAll(v, "$TOKEN$", token)
			}
			req.Header.Set(k, v)
		}
	}

	// 5. Execute request
	client := &http.Client{
		Timeout: 60 * time.Second,
	}
	// Apply proxy settings if available
	client = util.SetProxy(&cfg.SDKConfig, client)

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			log.Warnf("failed to close response body: %v", err)
		}
	}()

	// 6. Print response
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("failed to read response body: %w", err)
	}

	fmt.Printf("%s", string(respBody))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("request failed with status %d", resp.StatusCode)
	}
	return nil
}

func authEmail(auth *coreauth.Auth) string {
	if auth == nil {
		return ""
	}
	if auth.Metadata != nil {
		if v, ok := auth.Metadata["email"].(string); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func resolveTokenForAuth(ctx context.Context, cfg *config.Config, auth *coreauth.Auth, store coreauth.Store) (string, error) {
	if auth == nil {
		return "", nil
	}

	provider := strings.ToLower(strings.TrimSpace(auth.Provider))
	if provider == "gemini" {
		return refreshGeminiOAuthAccessToken(ctx, cfg, auth, store)
	}
	if provider == "antigravity" {
		return refreshAntigravityOAuthAccessToken(ctx, cfg, auth, store)
	}

	// Fallback to metadata
	return tokenValueForAuth(auth), nil
}

func tokenValueForAuth(auth *coreauth.Auth) string {
	if auth == nil {
		return ""
	}
	if v := tokenValueFromMetadata(auth.Metadata); v != "" {
		return v
	}
	if auth.Attributes != nil {
		if v := strings.TrimSpace(auth.Attributes["api_key"]); v != "" {
			return v
		}
	}
	return ""
}

func tokenValueFromMetadata(metadata map[string]any) string {
	if len(metadata) == 0 {
		return ""
	}
	if v, ok := metadata["access_token"].(string); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	if v, ok := metadata["accessToken"].(string); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	if tokenRaw, ok := metadata["token"]; ok && tokenRaw != nil {
		switch typed := tokenRaw.(type) {
		case string:
			if v := strings.TrimSpace(typed); v != "" {
				return v
			}
		case map[string]any:
			if v, ok := typed["access_token"].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}

func refreshGeminiOAuthAccessToken(ctx context.Context, cfg *config.Config, auth *coreauth.Auth, store coreauth.Store) (string, error) {
	if auth.Metadata == nil {
		return "", fmt.Errorf("gemini oauth metadata missing")
	}

	var token oauth2.Token
	// Construct token from metadata
	if tokenRaw, ok := auth.Metadata["token"].(map[string]any); ok {
		if b, err := json.Marshal(tokenRaw); err == nil {
			_ = json.Unmarshal(b, &token)
		}
	} else {
		token.AccessToken = tokenValueFromMetadata(auth.Metadata)
		token.RefreshToken, _ = auth.Metadata["refresh_token"].(string)
		token.TokenType, _ = auth.Metadata["token_type"].(string)
		if expiry, ok := auth.Metadata["expiry"].(string); ok {
			token.Expiry, _ = time.Parse(time.RFC3339, expiry)
		}
	}

	if token.AccessToken == "" {
		token.AccessToken = tokenValueFromMetadata(auth.Metadata)
	}

	conf := &oauth2.Config{
		ClientID:     gemini.ClientID,
		ClientSecret: gemini.ClientSecret,
		Scopes:       gemini.Scopes,
		Endpoint:     google.Endpoint,
	}

	proxyClient := util.SetProxy(&cfg.SDKConfig, &http.Client{})
	ctx = context.WithValue(ctx, oauth2.HTTPClient, proxyClient)

	src := conf.TokenSource(ctx, &token)
	newToken, err := src.Token()
	if err != nil {
		return "", err
	}

	if newToken.AccessToken != token.AccessToken {
		var newTokenMap map[string]any
		b, _ := json.Marshal(newToken)
		_ = json.Unmarshal(b, &newTokenMap)

		if auth.Metadata == nil {
			auth.Metadata = make(map[string]any)
		}

		auth.Metadata["access_token"] = newToken.AccessToken
		auth.Metadata["token_type"] = newToken.TokenType
		auth.Metadata["refresh_token"] = newToken.RefreshToken
		auth.Metadata["expiry"] = newToken.Expiry.Format(time.RFC3339)

		if _, ok := auth.Metadata["token"]; ok {
			auth.Metadata["token"] = newTokenMap
		}

		auth.LastRefreshedAt = time.Now()
		auth.UpdatedAt = time.Now()

		_, _ = store.Save(ctx, auth)
	}

	return newToken.AccessToken, nil
}

func refreshAntigravityOAuthAccessToken(ctx context.Context, cfg *config.Config, auth *coreauth.Auth, store coreauth.Store) (string, error) {
	if auth.Metadata == nil {
		return "", fmt.Errorf("antigravity oauth metadata missing")
	}

	refreshToken, _ := auth.Metadata["refresh_token"].(string)
	if refreshToken == "" {
		return tokenValueFromMetadata(auth.Metadata), nil
	}

	svc := antigravity.NewAntigravityAuth(cfg, nil)
	tokenResp, err := svc.RefreshTokens(ctx, refreshToken)
	if err != nil {
		log.Warnf("Antigravity token refresh failed: %v. Using cached token.", err)
		return tokenValueFromMetadata(auth.Metadata), nil
	}

	if tokenResp.AccessToken == "" {
		return "", fmt.Errorf("antigravity refresh returned empty access token")
	}

	now := time.Now()
	auth.Metadata["access_token"] = tokenResp.AccessToken
	if tokenResp.RefreshToken != "" {
		auth.Metadata["refresh_token"] = tokenResp.RefreshToken
	}
	if tokenResp.ExpiresIn > 0 {
		auth.Metadata["expires_in"] = tokenResp.ExpiresIn
		auth.Metadata["timestamp"] = now.UnixMilli()
		auth.Metadata["expired"] = now.Add(time.Duration(tokenResp.ExpiresIn) * time.Second).Format(time.RFC3339)
	}
	auth.Metadata["type"] = "antigravity"
	auth.LastRefreshedAt = now
	auth.UpdatedAt = now

	_, _ = store.Save(ctx, auth)

	return tokenResp.AccessToken, nil
}
