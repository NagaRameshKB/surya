// Package authn verifies OIDC bearer tokens and maps their claims to a tenancy.Principal.
// The tenant and environment come only from the verified token, never from request headers.
// Environment-scoped access tokens are minted by SURYA's token exchange (RFC 8693, M5/M6)
// from the enterprise IdP's token; the browser authorization-code flow and its RFC 9207
// `iss` response check arrive with the console in M6.
package authn
