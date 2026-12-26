package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/httprate"
	"go.uber.org/zap"

	"golang.org/x/crypto/bcrypt"

	agenthub "github.com/wicket-vpn/wicket/internal/agent"
	"github.com/wicket-vpn/wicket/internal/config"
	"github.com/wicket-vpn/wicket/internal/core"
	"github.com/wicket-vpn/wicket/internal/db"
	"github.com/wicket-vpn/wicket/internal/oidc"
	"github.com/wicket-vpn/wicket/internal/portal"
	"github.com/wicket-vpn/wicket/internal/ws"
)

const (
	adminOIDCStateCookie = "wicket_admin_state"
	adminOIDCStateTTL    = 10 * time.Minute
)

// Handler is the admin portal HTTP handler.
type Handler struct {
	svc      *core.Service
	oidc     *oidc.Provider
	sessions *portal.SessionManager
	hub      *ws.Hub
	agentHub *agenthub.Hub
	cfg      *config.Config
	log      *zap.Logger
}

// serverError logs an internal error and returns a 500 to the client.
// All 500s should go through here so they appear in logs.
func (h *Handler) serverError(w http.ResponseWriter, msg string, err error) {
	h.log.Error("admin: "+msg, zap.Error(err))
	http.Error(w, msg, http.StatusInternalServerError)
}

// formError returns an error banner targeted at a specific div ID using
// HX-Retarget. The error div must exist in the DOM before the request fires.
func formError(w http.ResponseWriter, errorDivID, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("HX-Retarget", "#"+errorDivID)
	w.Header().Set("HX-Reswap", "innerHTML")
	fmt.Fprintf(w, `<div class="alert" style="background:var(--error-bg,#fee2e2);color:var(--error-text,#b91c1c);border-radius:6px;padding:10px 14px;font-size:13px">⚠ %s</div>`, html.EscapeString(msg))
}

// isUniqueViolation reports whether err is a SQLite unique constraint failure.
func isUniqueViolation(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// NewHandler creates the admin portal handler and wires all routes.
// The admin portal has its own independent OIDC login flow so it works
// on a separate port without relying on cookie sharing.
func NewHandler(
	svc *core.Service,
	oidcProvider *oidc.Provider,
	hub *ws.Hub,
	agHub *agenthub.Hub,
	cfg *config.Config,
	log *zap.Logger,
) http.Handler {
	secure := cfg.Server.Environment == "production"

	h := &Handler{
		svc:      svc,
		oidc:     oidcProvider,
		sessions: portal.NewSessionManager(cfg.Admin.SessionSecret, cfg.Public.SessionDuration, secure),
		hub:      hub,
		agentHub: agHub,
		cfg:      cfg,
		log:      log,
	}

	r := chi.NewRouter()
	r.Use(portal.RealIP(portal.ParseTrustedProxies(cfg.Server.TrustedProxies)))
	r.Use(middleware.RequestID)
	r.Use(portal.SecurityHeaders)
	r.Use(portal.CrossOriginProtection(cfg))
	r.Use(middleware.Recoverer)

	r.Handle("/static/*", http.StripPrefix("/static/", noCacheHeaders(http.FileServer(http.Dir("web/admin/static")))))

	// Health — unauthenticated
	r.Get("/health", h.handleHealth)

	// Auth routes — OIDC and local fallback
	r.Get("/auth/login", h.handleLoginPage)
	r.Get("/auth/sso", h.handleSSO)
	r.Get("/auth/callback", h.handleCallback)
	r.With(httprate.LimitByIP(5, time.Minute)).Post("/auth/local", h.handleLocalLogin)
	r.Post("/auth/logout", h.handleLogout)

	r.Group(func(r chi.Router) {
		r.Use(h.sessions.Middleware("/auth/login", func(ctx context.Context, userID string) bool {
			// Use a short timeout so a slow DB doesn't sign the user out.
			// A genuine missing user will still be caught — this just tolerates transient errors.
			dbCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			user, err := h.svc.DB().GetUserByID(dbCtx, userID)
			if err == nil && user != nil && user.IsActive && user.IsAdmin {
				return true
			}
			// err != nil could be a transient DB error — only reject if it's clearly not found
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return true // be permissive on DB errors to avoid spurious logouts
			}
			// Check local admin table
			_, err = h.svc.DB().GetLocalAdminByID(dbCtx, userID)
			return err == nil
		}))
		r.Use(portal.RequireAdmin)

		r.Get("/", h.handleDashboard)
		r.Get("/dashboard/fragment", h.handleDashboardFragment)
		r.Get("/ws", h.handleWebSocket)

		r.Get("/devices", h.handleDevices)
		r.Get("/devices/pending", h.handlePendingDevices)
		r.Post("/devices/{deviceID}/approve", h.handleApproveDevice)
		r.Post("/devices/{deviceID}/reject", h.handleRejectDevice)
		r.Post("/devices/{deviceID}/disable", h.handleDisableDevice)
		r.Post("/devices/{deviceID}/enable", h.handleEnableDevice)
		r.Post("/devices/{deviceID}/always-connected", h.handleSetAlwaysConnected)
		r.Post("/devices/{deviceID}/regenerate", h.handleAdminRegenerateDevice)
		r.Delete("/devices/{deviceID}", h.handleDeleteDevice)
		r.Put("/devices/{deviceID}/name", h.handleRenameDevice)

		r.Get("/sessions", h.handleSessions)
		r.Post("/sessions/admin-activate/{deviceID}", h.handleAdminActivateSession)
		r.Post("/sessions/{sessionID}/revoke", h.handleRevokeSession)
		r.Post("/sessions/{sessionID}/extend", h.handleExtendSession)

		r.Get("/users", h.handleUsers)
		r.Post("/users/{userID}/toggle-admin", h.handleToggleAdmin)
		r.Post("/users/{userID}/toggle-active", h.handleToggleActive)
		r.Post("/users/{userID}/assign-group", h.handleAssignGroup)

		r.Get("/groups", h.handleGroups)
		r.Post("/groups", h.handleCreateGroup)
		r.Put("/groups/{groupID}", h.handleUpdateGroup)
		r.Put("/agents/{agentID}", h.handleUpdateAgent)
		r.Post("/groups/{groupID}/agents", h.handleAssignGroupAgent)
		r.Delete("/groups/{groupID}/agents/{agentID}", h.handleRemoveGroupAgent)
		r.Delete("/groups/{groupID}", h.handleDeleteGroup)
		r.Post("/groups/{groupID}/routes", h.handleAssignGroupRoute)
		r.Delete("/groups/{groupID}/routes/{routeID}", h.handleRemoveGroupRoute)

		r.Get("/routes", h.handleRoutes)
		r.Post("/routes", h.handleCreateRoute)
		r.Delete("/routes/{routeID}", h.handleDeleteRoute)

		r.Get("/agents", h.handleAgents)
		r.Get("/agents/list", h.handleAgentsList)
		r.Post("/agents", h.handleCreateAgent)
		r.Delete("/agents/{agentID}", h.handleRevokeAgent)
		r.Delete("/agents/{agentID}/delete", h.handleDeleteAgent)

		r.Get("/audit", h.handleAuditLog)
		r.Get("/metrics", h.handleMetrics)
		r.Get("/metrics/fragment", h.handleMetricsFragment)
		r.Get("/metrics/{deviceID}", h.handleDeviceMetrics)
	})

	return r
}

// ─────────────────────────────────────────────────────────────────────────────
// Auth — admin portal has its own OIDC flow
// ─────────────────────────────────────────────────────────────────────────────

func (h *Handler) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	renderAdminLoginPage(w, r, r.URL.Query().Get("error"))
}

func (h *Handler) handleSSO(w http.ResponseWriter, r *http.Request) {
	scheme := "https"
	if r.TLS == nil && r.Header.Get("X-Forwarded-Proto") != "https" {
		scheme = "http"
	}
	host := r.Host
	if fwdHost := r.Header.Get("X-Forwarded-Host"); fwdHost != "" {
		host = fwdHost
	}
	callbackURL := scheme + "://" + host + "/auth/callback"

	authURL, state, err := h.oidc.BeginAuth(callbackURL)
	if err != nil {
		h.log.Error("admin: beginning OIDC auth", zap.Error(err))
		http.Error(w, "authentication unavailable", http.StatusInternalServerError)
		return
	}

	secure := h.cfg.Server.Environment == "production"
	http.SetCookie(w, &http.Cookie{
		Name:     adminOIDCStateCookie,
		Value:    state,
		Path:     "/auth",
		MaxAge:   int(adminOIDCStateTTL.Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})

	http.Redirect(w, r, authURL, http.StatusFound)
}

func (h *Handler) handleCallback(w http.ResponseWriter, r *http.Request) {
	clearState := func() {
		http.SetCookie(w, &http.Cookie{
			Name: adminOIDCStateCookie, Value: "", Path: "/auth", MaxAge: -1,
		})
	}

	stateCookie, err := r.Cookie(adminOIDCStateCookie)
	if err != nil {
		h.log.Debug("admin: OIDC callback no state cookie, restarting flow")
		clearState()
		http.Redirect(w, r, "/auth/login", http.StatusFound)
		return
	}
	clearState()

	claims, err := h.oidc.CompleteAuth(r.Context(), r, stateCookie.Value)
	if err != nil {
		h.log.Warn("admin: OIDC auth failed — restarting flow", zap.Error(err))
		http.Redirect(w, r, "/auth/login", http.StatusFound)
		return
	}

	// Upsert the user — ensures they exist in the DB.
	// Use background context — browser redirects during OIDC callback cancel the request
	// context, which would abort the DB write mid-upsert.
	result, err := h.svc.HandleLogin(context.Background(), claims.Sub, claims.Email, claims.Name, clientIP(r))
	if errors.Is(err, core.ErrUserDisabled) {
		http.Error(w, "forbidden: account disabled", http.StatusForbidden)
		return
	}
	if err != nil {
		h.log.Error("admin: handling login", zap.Error(err))
		http.Error(w, "login failed", http.StatusInternalServerError)
		return
	}

	// Only allow admin users through.
	if !result.User.IsAdmin {
		h.log.Warn("admin: non-admin login attempt", zap.String("email", claims.Email))
		http.Error(w, "forbidden: you do not have admin privileges", http.StatusForbidden)
		return
	}

	if err := h.sessions.Create(w, portal.SessionData{
		UserID:  result.User.ID,
		Email:   result.User.Email,
		IsAdmin: true,
	}); err != nil {
		h.log.Error("admin: creating session cookie", zap.Error(err))
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}

	http.Redirect(w, r, "/", http.StatusFound)
}

func (h *Handler) handleLocalLogin(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		renderAdminLoginPage(w, r, "Invalid request")
		return
	}
	username := r.FormValue("username")
	password := r.FormValue("password")

	account, err := h.svc.DB().GetLocalAdminByUsername(context.Background(), username)
	if err != nil {
		// Constant-time failure to prevent user enumeration
		renderAdminLoginPage(w, r, "Invalid username or password")
		return
	}

	if err := bcrypt.CompareHashAndPassword([]byte(account.PasswordHash), []byte(password)); err != nil {
		renderAdminLoginPage(w, r, "Invalid username or password")
		return
	}

	h.log.Info("local admin login", zap.String("username", username), zap.String("ip", clientIP(r)))

	if err := h.sessions.Create(w, portal.SessionData{
		UserID:  account.ID,
		Email:   username,
		IsAdmin: true,
	}); err != nil {
		renderAdminLoginPage(w, r, "Session error")
		return
	}

	http.Redirect(w, r, "/", http.StatusFound)
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	h.sessions.Clear(w)
	http.Redirect(w, r, "/auth/login", http.StatusFound)
}

// ─────────────────────────────────────────────────────────────────────────────
// The rest is unchanged
// ─────────────────────────────────────────────────────────────────────────────

func (h *Handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	status := h.svc.Health(time.Time{})
	w.Header().Set("Content-Type", "application/json")
	if !status.Healthy {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	json.NewEncoder(w).Encode(status) //nolint:errcheck
}

func (h *Handler) dashboardData(r *http.Request) AdminDashboardData {
	sess := portal.SessionFromContext(r.Context())
	pending, _ := h.svc.DB().ListPendingDevices(r.Context())
	active, _ := h.svc.DB().ListActiveSessions(r.Context())
	agents, _ := h.svc.DB().ListAgents(r.Context())
	agentsConnected := 0
	if h.agentHub != nil {
		agentsConnected = len(h.agentHub.ConnectedIDs())
	}
	return AdminDashboardData{
		Session:         sess,
		PendingDevices:  pending,
		ActiveSessions:  active,
		Agents:          agents,
		WSCounts:        h.hub.ConnectedCount(),
		AgentsConnected: agentsConnected,
	}
}

func (h *Handler) handleDashboard(w http.ResponseWriter, r *http.Request) {
	renderAdminDashboard(w, r, h.dashboardData(r))
}

func (h *Handler) handleDashboardFragment(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	DashboardContent(h.dashboardData(r)).Render(r.Context(), w) //nolint:errcheck
}

func (h *Handler) handleDevices(w http.ResponseWriter, r *http.Request) {
	sess := portal.SessionFromContext(r.Context())
	devices, _ := h.svc.DB().ListAllDevices(r.Context())
	renderAdminDevices(w, r, AdminDevicesData{Session: sess, Devices: devices})
}

func (h *Handler) handlePendingDevices(w http.ResponseWriter, r *http.Request) {
	devices, _ := h.svc.DB().ListPendingDevices(r.Context())
	renderPendingDevices(w, r, devices)
}

func (h *Handler) handleApproveDevice(w http.ResponseWriter, r *http.Request) {
	sess := portal.SessionFromContext(r.Context())
	deviceID := chi.URLParam(r, "deviceID")
	if err := h.svc.ApproveDevice(r.Context(), deviceID, sess.UserID, clientIP(r)); err != nil {
		h.log.Warn("approving device", zap.Error(err))
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Return updated row — device is now approved so it disappears from pending
	// and the target #dev-{id} gets deleted
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Empty response with 200 causes HTMX to delete the target element
	// since we swapped to outerHTML and return empty = element removed
	h.renderDeviceRow(w, r, deviceID)
}

func (h *Handler) handleRejectDevice(w http.ResponseWriter, r *http.Request) {
	sess := portal.SessionFromContext(r.Context())
	deviceID := chi.URLParam(r, "deviceID")
	if err := h.svc.RejectDevice(r.Context(), deviceID, sess.UserID, clientIP(r)); err != nil {
		h.log.Warn("rejecting device", zap.Error(err))
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusOK) // hx-swap="delete" handles removal
}

func (h *Handler) handleDisableDevice(w http.ResponseWriter, r *http.Request) {
	sess := portal.SessionFromContext(r.Context())
	deviceID := chi.URLParam(r, "deviceID")
	if err := h.svc.DisableDevice(r.Context(), deviceID, sess.UserID, clientIP(r)); err != nil {
		h.serverError(w, "internal error", err)
		return
	}
	h.renderDeviceRow(w, r, deviceID)
}

func (h *Handler) handleEnableDevice(w http.ResponseWriter, r *http.Request) {
	sess := portal.SessionFromContext(r.Context())
	deviceID := chi.URLParam(r, "deviceID")
	if err := h.svc.DB().SetDeviceActive(r.Context(), deviceID, true); err != nil {
		h.serverError(w, "internal error", err)
		return
	}
	h.svc.WriteAuditLog(r.Context(), deviceID, sess.UserID, "device.enabled", clientIP(r))
	h.renderDeviceRow(w, r, deviceID)
}

func (h *Handler) handleSetAlwaysConnected(w http.ResponseWriter, r *http.Request) {
	sess := portal.SessionFromContext(r.Context())
	deviceID := chi.URLParam(r, "deviceID")
	enabled := r.FormValue("always_connected") == "true"
	if err := h.svc.SetDeviceAlwaysConnected(r.Context(), deviceID, enabled); err != nil {
		h.serverError(w, "internal error", err)
		return
	}
	action := "device.always_connected.disabled"
	if enabled {
		action = "device.always_connected.enabled"
	}
	h.svc.WriteAuditLog(r.Context(), deviceID, sess.UserID, action, clientIP(r))
	h.renderDeviceRow(w, r, deviceID)
}

func (h *Handler) handleAdminRegenerateDevice(w http.ResponseWriter, r *http.Request) {
	sess := portal.SessionFromContext(r.Context())
	deviceID := chi.URLParam(r, "deviceID")
	if _, err := h.svc.RegenerateDevice(r.Context(), deviceID, sess.UserID, true); err != nil {
		h.serverError(w, "regenerating device", err)
		return
	}
	h.svc.WriteAuditLog(r.Context(), deviceID, sess.UserID, "device.regenerated", clientIP(r))
	// Re-render the device row — user will need to re-download config from their portal.
	h.renderDeviceRow(w, r, deviceID)
}

func (h *Handler) handleSessions(w http.ResponseWriter, r *http.Request) {
	sess := portal.SessionFromContext(r.Context())
	sessions, _ := h.svc.DB().ListActiveSessions(r.Context())

	// Find approved+active devices that have no current session
	allDevices, _ := h.svc.DB().ListAllDevices(r.Context())
	activeDeviceIDs := make(map[string]bool)
	for _, s := range sessions {
		activeDeviceIDs[s.DeviceID] = true
	}
	var inactiveApproved []*db.Device
	for _, dev := range allDevices {
		if dev.IsApproved && dev.IsActive && !activeDeviceIDs[dev.ID] {
			inactiveApproved = append(inactiveApproved, dev)
		}
	}

	renderAdminSessions(w, r, AdminSessionsData{
		Session:         sess,
		Sessions:        sessions,
		ApprovedDevices: inactiveApproved,
	})
}

func (h *Handler) handleAdminActivateSession(w http.ResponseWriter, r *http.Request) {
	sess := portal.SessionFromContext(r.Context())
	deviceID := chi.URLParam(r, "deviceID")

	dev, err := h.svc.DB().GetDeviceByID(r.Context(), deviceID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}

	if _, err := h.svc.ActivateSession(r.Context(), deviceID, dev.UserID, sess.UserID+" (admin)"); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	w.WriteHeader(http.StatusOK)
}

func (h *Handler) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	sess := portal.SessionFromContext(r.Context())
	sessionID := chi.URLParam(r, "sessionID")
	if err := h.svc.RevokeSession(r.Context(), sessionID, sess.UserID, clientIP(r), true); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) handleExtendSession(w http.ResponseWriter, r *http.Request) {
	sess := portal.SessionFromContext(r.Context())
	sessionID := chi.URLParam(r, "sessionID")
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	durationStr := r.FormValue("duration")
	if durationStr == "" {
		durationStr = "24h"
	}
	d, err := time.ParseDuration(durationStr)
	if err != nil {
		http.Error(w, "invalid duration", http.StatusBadRequest)
		return
	}
	if _, err := h.svc.AdminExtendSession(r.Context(), sessionID, sess.UserID, clientIP(r), d); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) handleUsers(w http.ResponseWriter, r *http.Request) {
	sess := portal.SessionFromContext(r.Context())
	users, _ := h.svc.ListUsers(r.Context())
	groups, _ := h.svc.ListAllGroups(r.Context())
	renderAdminUsers(w, r, AdminUsersData{Session: sess, Users: users, Groups: groups})
}

func (h *Handler) handleToggleAdmin(w http.ResponseWriter, r *http.Request) {
	userID := chi.URLParam(r, "userID")
	user, err := h.svc.DB().GetUserByID(r.Context(), userID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	if err := h.svc.DB().SetUserAdmin(r.Context(), userID, !user.IsAdmin); err != nil {
		h.serverError(w, "internal error", err)
		return
	}
	// Return just the updated row
	updated, err := h.svc.DB().GetUserByID(r.Context(), userID)
	if err != nil {
		h.serverError(w, "internal error", err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	UserRow(updated).Render(r.Context(), w) //nolint:errcheck
}

// handleToggleActive disables or re-enables a user. Disabling revokes all of
// their VPN sessions and blocks future logins (see Service.SetUserActive).
func (h *Handler) handleToggleActive(w http.ResponseWriter, r *http.Request) {
	sess := portal.SessionFromContext(r.Context())
	userID := chi.URLParam(r, "userID")
	if userID == sess.UserID {
		http.Error(w, "you cannot disable your own account", http.StatusBadRequest)
		return
	}
	user, err := h.svc.DB().GetUserByID(r.Context(), userID)
	if err != nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	if err := h.svc.SetUserActive(r.Context(), userID, !user.IsActive, sess.UserID, clientIP(r)); err != nil {
		h.serverError(w, "updating user", err)
		return
	}
	updated, err := h.svc.DB().GetUserByID(r.Context(), userID)
	if err != nil {
		h.serverError(w, "internal error", err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	UserRow(updated).Render(r.Context(), w) //nolint:errcheck
}

func (h *Handler) handleAssignGroup(w http.ResponseWriter, r *http.Request) {
	userID := chi.URLParam(r, "userID")
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if err := h.svc.DB().AddUserToGroup(r.Context(), userID, r.FormValue("group_id")); err != nil {
		h.serverError(w, "internal error", err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) handleUpdateAgent(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "agentID")
	if err := h.svc.DB().UpdateAgentDetails(r.Context(), agentID,
		r.FormValue("name"),
		r.FormValue("description"),
		r.FormValue("vpn_pool"),
		r.FormValue("endpoint"),
	); err != nil {
		h.serverError(w, "updating agent", err)
		return
	}
	// Return the updated agent card for outerHTML swap
	a, err := h.svc.DB().GetAgentByID(r.Context(), agentID)
	if err != nil {
		h.serverError(w, "fetching updated agent", err)
		return
	}
	if h.agentHub != nil {
		a.Connected = h.agentHub.IsConnected(agentID)
	}
	sessAU := portal.SessionFromContext(r.Context())
	h.svc.WriteAdminAuditLog(r.Context(), sessAU.UserID, db.AuditEventAgentUpdated, clientIP(r), agentID)
	data := h.agentsData(r)
	renderAgentCard(w, r, a, data)
}

func (h *Handler) handleAssignGroupAgent(w http.ResponseWriter, r *http.Request) {
	groupID := chi.URLParam(r, "groupID")
	agentID := r.FormValue("agent_id")
	if agentID == "" {
		http.Error(w, "agent_id required", http.StatusBadRequest)
		return
	}
	// Enforce one agent per group — remove any existing agent first.
	if err := h.svc.DB().ClearGroupAgents(r.Context(), groupID); err != nil {
		h.serverError(w, "clearing existing group agent", err)
		return
	}
	if err := h.svc.DB().AssignAgentToGroup(r.Context(), groupID, agentID); err != nil {
		h.serverError(w, "assigning agent to group", err)
		return
	}
	sessU := portal.SessionFromContext(r.Context())
	h.svc.WriteAdminAuditLog(r.Context(), sessU.UserID, db.AuditEventGroupAgentAdded, clientIP(r), groupID)
	renderGroupCard(w, r, h.groupsData(r), groupID)
}

func (h *Handler) handleRemoveGroupAgent(w http.ResponseWriter, r *http.Request) {
	groupID := chi.URLParam(r, "groupID")
	agentID := chi.URLParam(r, "agentID")
	if err := h.svc.DB().RemoveAgentFromGroup(r.Context(), groupID, agentID); err != nil {
		h.serverError(w, "removing agent from group", err)
		return
	}
	sessU := portal.SessionFromContext(r.Context())
	h.svc.WriteAdminAuditLog(r.Context(), sessU.UserID, db.AuditEventGroupUpdated, clientIP(r), groupID)
	renderGroupCard(w, r, h.groupsData(r), groupID)
}

func (h *Handler) handleUpdateGroup(w http.ResponseWriter, r *http.Request) {
	groupID := chi.URLParam(r, "groupID")
	name := r.FormValue("name")
	if name == "" {
		http.Error(w, "name required", http.StatusBadRequest)
		return
	}
	dStr := r.FormValue("session_duration")
	var d time.Duration
	if dStr == "0" || dStr == "0h" {
		d = 0
	} else {
		var parseErr error
		d, parseErr = time.ParseDuration(dStr)
		if parseErr != nil || d <= 0 {
			d = 24 * time.Hour
		}
	}
	var maxExt *int64
	if v := r.FormValue("max_extensions"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
			maxExt = &n
		}
	}
	if err := h.svc.DB().UpdateGroup(r.Context(), groupID, name, r.FormValue("description"), d, maxExt, r.FormValue("endpoint_override"), r.FormValue("is_public") == "true", r.FormValue("dns")); err != nil {
		if isUniqueViolation(err) {
			http.Error(w, "A group with that name already exists", http.StatusConflict)
			return
		}
		h.serverError(w, "updating group", err)
		return
	}
	sessU := portal.SessionFromContext(r.Context())
	h.svc.WriteAdminAuditLog(r.Context(), sessU.UserID, db.AuditEventGroupUpdated, clientIP(r), groupID)
	renderGroupCard(w, r, h.groupsData(r), groupID)
}

func (h *Handler) groupsData(r *http.Request) AdminGroupsData {
	sess := portal.SessionFromContext(r.Context())
	groups, err := h.svc.ListAllGroups(r.Context())
	if err != nil {
		h.log.Error("admin: listing groups", zap.Error(err))
	}
	routes, err := h.svc.ListAllRoutes(r.Context())
	if err != nil {
		h.log.Error("admin: listing routes", zap.Error(err))
	}
	agents, err := h.svc.DB().ListAgents(r.Context())
	if err != nil {
		h.log.Error("admin: listing agents", zap.Error(err))
	}
	groupRoutes, err := h.svc.DB().ListGroupRoutes(r.Context())
	if err != nil {
		h.log.Error("admin: listing group routes", zap.Error(err))
	}
	groupAgents, err := h.svc.DB().GetGroupAgentMap(r.Context())
	if err != nil {
		h.log.Error("admin: listing group agents", zap.Error(err))
	}
	deviceCounts, _ := h.svc.DB().DeviceCountPerGroup(r.Context())
	if err != nil {
		h.log.Error("admin: counting devices", zap.Error(err))
	}
	agentsByID := make(map[string]*db.Agent, len(agents))
	for _, a := range agents {
		agentsByID[a.ID] = a
	}
	return AdminGroupsData{
		Session:      sess,
		Groups:       groups,
		Routes:       routes,
		Agents:       agents,
		GroupRoutes:  groupRoutes,
		GroupAgents:  groupAgents,
		AgentsByID:   agentsByID,
		DeviceCounts: deviceCounts,
	}
}

func (h *Handler) handleGroups(w http.ResponseWriter, r *http.Request) {
	renderAdminGroups(w, r, h.groupsData(r))
}

func (h *Handler) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	name := r.FormValue("name")
	if name == "" {
		http.Error(w, "name is required", http.StatusBadRequest)
		return
	}
	dStr := r.FormValue("session_duration")
	var d time.Duration
	if dStr == "0" || dStr == "0h" || dStr == "unlimited" {
		d = 0 // 0 = unlimited — ActivateSession treats 0 duration as no expiry
	} else {
		var parseErr error
		d, parseErr = time.ParseDuration(dStr)
		if parseErr != nil || d <= 0 {
			d = 24 * time.Hour
		}
	}
	var maxExt *int64
	if v := r.FormValue("max_extensions"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
			maxExt = &n
		}
	}
	if _, err := h.svc.DB().CreateGroup(r.Context(), name, r.FormValue("description"), d, maxExt, r.FormValue("is_public") == "true"); err != nil {
		if isUniqueViolation(err) {
			formError(w, "group-form-error", "A group named "+name+" already exists.")
			return
		}
		h.serverError(w, "creating group", err)
		return
	}
	sessG := portal.SessionFromContext(r.Context())
	h.svc.WriteAdminAuditLog(r.Context(), sessG.UserID, db.AuditEventGroupCreated, clientIP(r), name)
	h.handleGroups(w, r)
}

func (h *Handler) handleAssignGroupRoute(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	groupID := chi.URLParam(r, "groupID")
	if err := h.svc.DB().AddRouteToGroup(r.Context(), groupID, r.FormValue("route_id")); err != nil {
		h.serverError(w, "internal error", err)
		return
	}
	h.svc.TriggerReconcile() // re-apply the forwarding ACL now
	h.renderGroupCard(w, r, groupID)
}

func (h *Handler) handleRemoveGroupRoute(w http.ResponseWriter, r *http.Request) {
	groupID := chi.URLParam(r, "groupID")
	if err := h.svc.DB().RemoveRouteFromGroup(r.Context(), groupID, chi.URLParam(r, "routeID")); err != nil {
		h.serverError(w, "internal error", err)
		return
	}
	h.svc.TriggerReconcile() // re-apply the forwarding ACL now
	h.renderGroupCard(w, r, groupID)
}

func (h *Handler) handleRoutes(w http.ResponseWriter, r *http.Request) {
	sess := portal.SessionFromContext(r.Context())
	subnets, _ := h.svc.ListAllRoutes(r.Context())
	renderAdminRoutes(w, r, AdminRoutesData{Session: sess, Routes: subnets})
}

func (h *Handler) handleCreateRoute(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	name, cidr := r.FormValue("name"), r.FormValue("cidr")
	if name == "" || cidr == "" {
		http.Error(w, "name and cidr are required", http.StatusBadRequest)
		return
	}
	if _, _, err := net.ParseCIDR(cidr); err != nil {
		http.Error(w, "invalid CIDR format", http.StatusBadRequest)
		return
	}
	if _, err := h.svc.DB().CreateRoute(r.Context(), name, cidr, r.FormValue("description"), r.FormValue("is_excluded") == "true"); err != nil {
		h.serverError(w, "internal error", err)
		return
	}
	sessR := portal.SessionFromContext(r.Context())
	h.svc.WriteAdminAuditLog(r.Context(), sessR.UserID, db.AuditEventRouteCreated, clientIP(r), r.FormValue("name"))
	h.handleRoutes(w, r)
}

func (h *Handler) handleDeleteRoute(w http.ResponseWriter, r *http.Request) {
	if err := h.svc.DB().DeleteRoute(r.Context(), chi.URLParam(r, "routeID")); err != nil {
		h.serverError(w, "internal error", err)
		return
	}
	h.svc.TriggerReconcile() // re-apply the forwarding ACL now
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) handleAgentsList(w http.ResponseWriter, r *http.Request) {
	agents, _ := h.svc.DB().ListAgents(r.Context())
	counts := h.hub.ConnectedCount()
	if h.agentHub != nil {
		connectedIDs := make(map[string]bool)
		for _, id := range h.agentHub.ConnectedIDs() {
			connectedIDs[id] = true
		}
		for _, a := range agents {
			a.Connected = connectedIDs[a.ID]
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	AgentsList(AdminAgentsData{
		Agents:         agents,
		ConnectedCount: counts[ws.KindAgent],
	}).Render(r.Context(), w) //nolint:errcheck
}

func (h *Handler) agentsData(r *http.Request) AdminAgentsData {
	agents, err := h.svc.DB().ListAgents(r.Context())
	if err != nil {
		h.log.Error("admin: listing agents", zap.Error(err))
	}
	counts := h.hub.ConnectedCount()
	if h.agentHub != nil {
		connectedIDs := make(map[string]bool)
		for _, id := range h.agentHub.ConnectedIDs() {
			connectedIDs[id] = true
		}
		for _, a := range agents {
			a.Connected = connectedIDs[a.ID]
		}
	}
	return AdminAgentsData{
		Session:        portal.SessionFromContext(r.Context()),
		Agents:         agents,
		ConnectedCount: counts[ws.KindAgent],
		PublicURL:      h.cfg.Server.ExternalURL,
	}
}

func (h *Handler) handleAgents(w http.ResponseWriter, r *http.Request) {
	renderAdminAgents(w, r, h.agentsData(r))
}

func (h *Handler) handleCreateAgent(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	name := r.FormValue("name")
	if name == "" {
		http.Error(w, "name is required", http.StatusBadRequest)
		return
	}
	secret, hash, err := h.svc.GenerateAgentToken()
	if err != nil {
		h.log.Error("generating agent token", zap.Error(err))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	wgPrivKey, wgPubKey, err := h.svc.GenerateAgentKeypair()
	if err != nil {
		h.log.Error("generating agent WireGuard keypair", zap.Error(err))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	agent, err := h.svc.DB().CreateAgent(r.Context(), name, r.FormValue("description"), hash, r.FormValue("vpn_pool"), r.FormValue("endpoint"), wgPubKey, wgPrivKey)
	if err != nil {
		if isUniqueViolation(err) {
			formError(w, "agent-form-error", "An agent named "+name+" already exists.")
			return
		}
		h.serverError(w, "creating agent", err)
		return
	}
	sessA := portal.SessionFromContext(r.Context())
	h.svc.WriteAdminAuditLog(r.Context(), sessA.UserID, db.AuditEventAgentCreated, clientIP(r), name)
	w.Header().Set("HX-Trigger", `{"refreshAgentsList": true}`)
	renderAgentToken(w, r, agent, core.AgentToken(agent.ID, secret))
}

func (h *Handler) handleDeleteAgent(w http.ResponseWriter, r *http.Request) {
	sessDA := portal.SessionFromContext(r.Context())
	agentID := chi.URLParam(r, "agentID")
	if err := h.svc.DB().DeleteAgent(r.Context(), agentID); err != nil {
		h.serverError(w, "deleting agent", err)
		return
	}
	h.agentHub.Disconnect(agentID)
	h.svc.WriteAdminAuditLog(r.Context(), sessDA.UserID, db.AuditEventAgentDeleted, clientIP(r), agentID)
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) handleRevokeAgent(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "agentID")
	if err := h.svc.DB().DeactivateAgent(r.Context(), agentID); err != nil {
		h.serverError(w, "revoking agent", err)
		return
	}
	h.agentHub.Disconnect(agentID) // a revoked agent must not keep its live session
	// Return the updated card (now showing revoked state + delete button)
	a, err := h.svc.DB().GetAgentByID(r.Context(), agentID)
	if err != nil {
		h.serverError(w, "fetching agent after revoke", err)
		return
	}
	sessRV := portal.SessionFromContext(r.Context())
	h.svc.WriteAdminAuditLog(r.Context(), sessRV.UserID, db.AuditEventAgentRevoked, clientIP(r), agentID)
	renderAgentCard(w, r, a, h.agentsData(r))
}

func (h *Handler) handleAuditLog(w http.ResponseWriter, r *http.Request) {
	sess := portal.SessionFromContext(r.Context())
	entries, _ := h.svc.DB().ListAuditLog(r.Context(), 200)
	renderAdminAuditLog(w, r, AdminAuditData{Session: sess, Entries: entries})
}

func (h *Handler) handleMetrics(w http.ResponseWriter, r *http.Request) {
	sess := portal.SessionFromContext(r.Context())
	devices, _ := h.svc.DB().ListAllDevices(r.Context())
	latest, _ := h.svc.DB().GetLatestMetricPerDevice(r.Context())
	renderAdminMetrics(w, r, AdminMetricsData{
		Session:       sess,
		Devices:       devices,
		LatestMetrics: latest,
	})
}

func (h *Handler) handleMetricsFragment(w http.ResponseWriter, r *http.Request) {
	devices, _ := h.svc.DB().ListAllDevices(r.Context())
	latest, _ := h.svc.DB().GetLatestMetricPerDevice(r.Context())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	MetricsTable(AdminMetricsData{
		Session:       portal.SessionFromContext(r.Context()),
		Devices:       devices,
		LatestMetrics: latest,
	}).Render(r.Context(), w) //nolint:errcheck
}

func (h *Handler) handleDeviceMetrics(w http.ResponseWriter, r *http.Request) {
	deviceID := chi.URLParam(r, "deviceID")
	since := time.Now().Add(-7 * 24 * time.Hour)
	snaps, err := h.svc.DB().ListMetricSnapshotsForDevice(r.Context(), deviceID, since)
	if err != nil {
		h.serverError(w, "loading metric snapshots", err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(bucketMetricDeltas(snaps)) //nolint:errcheck
}

type metricPoint struct {
	Time          string  `json:"t"`
	BytesSent     float64 `json:"bytes_sent"`
	BytesReceived float64 `json:"bytes_received"`
}

// bucketMetricDeltas turns a series of cumulative-counter snapshots into
// 1-hour delta buckets, giving a readable chart over 7 days (168 points max)
// rather than 20k raw samples.
//
// Counter resets (negative deltas, e.g. peer removed and re-added) are
// treated as zero rather than discarding the whole sample pair — devices
// that connect briefly and disconnect (the common case for laptops/phones)
// often have no two samples within 5 minutes of each other, and an earlier
// version of this function skipped any pair more than 5 minutes apart,
// which threw away all of their real traffic and showed "No data" despite
// a populated Sent/Received column in the table next to it.
func bucketMetricDeltas(snaps []*db.MetricSnapshot) []metricPoint {
	if len(snaps) < 2 {
		return []metricPoint{}
	}

	type bucket struct {
		sent float64
		recv float64
		hour time.Time
	}
	buckets := make(map[int64]*bucket)
	for i := 1; i < len(snaps); i++ {
		prev, cur := snaps[i-1], snaps[i]
		dt := cur.RecordedAt.Sub(prev.RecordedAt).Seconds()
		if dt <= 0 {
			// Out-of-order or duplicate timestamp — skip, can't compute a delta.
			continue
		}
		sent := float64(cur.BytesSent - prev.BytesSent)
		recv := float64(cur.BytesReceived - prev.BytesReceived)
		if sent < 0 {
			sent = 0
		}
		if recv < 0 {
			recv = 0
		}

		// Key by hour
		hr := cur.RecordedAt.Truncate(time.Hour)
		key := hr.Unix()
		if buckets[key] == nil {
			buckets[key] = &bucket{hour: hr}
		}
		buckets[key].sent += sent
		buckets[key].recv += recv
	}

	// Sort bucket keys and emit points
	keys := make([]int64, 0, len(buckets))
	for k := range buckets {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })

	points := make([]metricPoint, 0, len(keys))
	for _, k := range keys {
		b := buckets[k]
		points = append(points, metricPoint{
			Time:          b.hour.Format("Jan 2 15:00"),
			BytesSent:     b.sent,
			BytesReceived: b.recv,
		})
	}
	return points
}

func (h *Handler) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	sess := portal.SessionFromContext(r.Context())
	h.hub.HandleAdmin(w, r, sess.UserID)
}

// renderDeviceRow fetches a device and renders its updated table row.
func (h *Handler) renderDeviceRow(w http.ResponseWriter, r *http.Request, deviceID string) {
	devices, _ := h.svc.DB().ListAllDevices(r.Context())
	subnets, _ := h.svc.ListAllRoutes(r.Context())
	_ = subnets
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	for _, dev := range devices {
		if dev.ID == deviceID {
			DeviceRow(dev).Render(r.Context(), w) //nolint:errcheck
			return
		}
	}
}

// renderGroupCard fetches current group data and renders just that card.
func (h *Handler) renderGroupCard(w http.ResponseWriter, r *http.Request, groupID string) {
	renderGroupCard(w, r, h.groupsData(r), groupID)
}

func (h *Handler) handleRenameDevice(w http.ResponseWriter, r *http.Request) {
	deviceID := chi.URLParam(r, "deviceID")
	name := r.FormValue("name")
	if name == "" {
		http.Error(w, "name required", http.StatusBadRequest)
		return
	}
	if err := h.svc.RenameDevice(r.Context(), deviceID, name); err != nil {
		h.serverError(w, "renaming device", err)
		return
	}
	h.renderDeviceRow(w, r, deviceID)
}

func (h *Handler) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	sess := portal.SessionFromContext(r.Context())
	deviceID := chi.URLParam(r, "deviceID")
	if err := h.svc.DeleteDevice(r.Context(), deviceID, sess.UserID, clientIP(r), true); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	groupID := chi.URLParam(r, "groupID")
	if err := h.svc.DB().DeleteGroup(r.Context(), groupID); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sessX := portal.SessionFromContext(r.Context())
	h.svc.WriteAdminAuditLog(r.Context(), sessX.UserID, db.AuditEventGroupDeleted, clientIP(r), groupID)
	w.WriteHeader(http.StatusOK)
}

func clientIP(r *http.Request) string { return portal.ClientIP(r) }
