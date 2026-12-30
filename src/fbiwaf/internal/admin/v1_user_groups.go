package admin

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/pwcrypto"
)

type consoleUserView struct {
	ID             string `json:"id"`
	Username       string `json:"username"`
	DisplayName    string `json:"display_name"`
	GroupID        string `json:"group_id"`
	GroupName      string `json:"group_name"`
	PasswordCipher string `json:"password_cipher"`
	Enabled        bool   `json:"enabled"`
	CreatedAt      string `json:"created_at,omitempty"`
	UpdatedAt      string `json:"updated_at,omitempty"`
}

func classifyPasswordCipher(stored string) string {
	s := strings.TrimSpace(stored)
	switch {
	case IsMilitaryHash(s):
		return "military_argon2id_aead"
	case IsBcryptHash(s):
		return "legacy_bcrypt"
	case s == "":
		return "unset"
	default:
		return "plain_debug"
	}
}

func buildVaultOverview(cfg *config.Config) map[string]any {
	st := pwcrypto.Status()
	rootCipher := "unset"
	militaryCount := 0
	legacyCount := 0
	totalAccounts := 0
	if cfg != nil {
		rootCipher = classifyPasswordCipher(cfg.Admin.Password)
		totalAccounts++
		if rootCipher == "military_argon2id_aead" {
			militaryCount++
		} else {
			legacyCount++
		}
		for _, u := range cfg.ConsoleUsers {
			totalAccounts++
			if IsMilitaryHash(u.PasswordHash) {
				militaryCount++
			} else {
				legacyCount++
			}
		}
		for _, a := range cfg.Accounts {
			if a.PasswordHash == "" {
				continue
			}
			totalAccounts++
			if IsMilitaryHash(a.PasswordHash) {
				militaryCount++
			} else {
				legacyCount++
			}
		}
	}
	return map[string]any{
		"status":         st,
		"root_cipher":    rootCipher,
		"total_accounts": totalAccounts,
		"military_count": militaryCount,
		"legacy_count":   legacyCount,
		"all_upgraded":   legacyCount == 0 && totalAccounts > 0,
	}
}

func mergedUserGroups(cfg *config.Config) []config.UserGroup {
	out := config.DefaultUserGroups()
	seen := make(map[string]bool, len(out))
	for _, g := range out {
		seen[g.ID] = true
	}
	if cfg != nil {
		for _, g := range cfg.UserGroups {
			if g.ID != "" && !seen[g.ID] {
				g.BuiltIn = false
				out = append(out, g)
				seen[g.ID] = true
			}
		}
	}
	return out
}

// v1UserGroups handles GET/PUT /api/v1/user-groups.
func (s *Server) v1UserGroups(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET", "PUT") {
		return
	}
	cfg := s.rt.Config()
	if cfg == nil {
		v1Error(w, 500, "config unavailable")
		return
	}
	if r.Method == "GET" {
		groups := mergedUserGroups(cfg)
		gNames := make(map[string]string, len(groups))
		for _, g := range groups {
			gNames[g.ID] = g.Name
		}
		users := make([]consoleUserView, 0, len(cfg.ConsoleUsers))
		for _, u := range cfg.ConsoleUsers {
			users = append(users, consoleUserView{
				ID:             u.ID,
				Username:       u.Username,
				DisplayName:    u.DisplayName,
				GroupID:        u.GroupID,
				GroupName:      gNames[u.GroupID],
				PasswordCipher: classifyPasswordCipher(u.PasswordHash),
				Enabled:        u.Enabled,
				CreatedAt:      u.CreatedAt,
				UpdatedAt:      u.UpdatedAt,
			})
		}
		v1JSON(w, 200, "ok", map[string]any{
			"admin_username":      cfg.Admin.User,
			"groups":              groups,
			"users":               users,
			"permissions_catalog": config.PermissionCatalog(),
			"vault":               buildVaultOverview(cfg),
		})
		return
	}

	var in struct {
		Groups []config.UserGroup `json:"groups"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	validPerms := config.ValidPermissionSet()
	builtins := make(map[string]bool)
	for _, g := range config.DefaultUserGroups() {
		builtins[g.ID] = true
	}
	var custom []config.UserGroup
	seen := make(map[string]bool)
	for _, g := range in.Groups {
		if g.BuiltIn || builtins[g.ID] {
			continue
		}
		g.ID = strings.TrimSpace(g.ID)
		g.Name = strings.TrimSpace(g.Name)
		if g.ID == "" {
			g.ID = fmt.Sprintf("grp_%d", time.Now().UnixNano())
		}
		if g.Name == "" {
			v1Error(w, 400, "用户组名称不能为空")
			return
		}
		if seen[g.ID] {
			v1Error(w, 400, "重复的用户组 ID: "+g.ID)
			return
		}
		seen[g.ID] = true
		var cleaned []string
		pSeen := make(map[string]bool)
		for _, p := range g.Permissions {
			if !validPerms[p] {
				v1Error(w, 400, "无效的权限标识: "+p)
				return
			}
			if !pSeen[p] {
				pSeen[p] = true
				cleaned = append(cleaned, p)
			}
		}
		if len(cleaned) == 0 {
			v1Error(w, 400, fmt.Sprintf("用户组「%s」至少需要勾选一项权限", g.Name))
			return
		}
		g.Permissions = cleaned
		g.BuiltIn = false
		custom = append(custom, g)
	}

	// Reject deleting a group still referenced by any console user.
	validGroupIDs := make(map[string]bool)
	for id := range builtins {
		validGroupIDs[id] = true
	}
	for _, g := range custom {
		validGroupIDs[g.ID] = true
	}
	for _, u := range cfg.ConsoleUsers {
		if !validGroupIDs[u.GroupID] {
			v1Error(w, 409, fmt.Sprintf("用户「%s」仍绑定在已删除的用户组 (%s)，请先调整成员所属组", u.Username, u.GroupID))
			return
		}
	}

	if err := s.mutate(func(c *config.Config) error {
		c.UserGroups = custom
		return nil
	}); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "USER_GROUPS_UPDATE", Msg: fmt.Sprintf("custom_groups=%d", len(custom))})
	}
	v1JSON(w, 200, "用户组与权限配置已保存", map[string]any{"groups": mergedUserGroups(s.rt.Config())})
}

// v1ConsoleUsers handles POST/PUT/DELETE /api/v1/console-users.
func (s *Server) v1ConsoleUsers(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "POST", "PUT", "DELETE") {
		return
	}
	cfg := s.rt.Config()
	if cfg == nil {
		v1Error(w, 500, "config unavailable")
		return
	}

	if r.Method == "DELETE" {
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			v1Error(w, 400, "id query parameter is required")
			return
		}
		removed := ""
		if err := s.mutate(func(c *config.Config) error {
			out := make([]config.ConsoleUser, 0, len(c.ConsoleUsers))
			for _, u := range c.ConsoleUsers {
				if u.ID == id {
					removed = u.Username
					continue
				}
				out = append(out, u)
			}
			if removed == "" {
				return fmt.Errorf("未找到指定成员")
			}
			c.ConsoleUsers = out
			return nil
		}); err != nil {
			v1Error(w, 404, err.Error())
			return
		}
		if s.rt.Log() != nil {
			s.rt.Log().Write(audit.Event{Kind: "management", Action: "CONSOLE_USER_DELETE", Msg: "username=" + removed})
		}
		v1JSON(w, 200, "成员已删除", map[string]any{"deleted": id})
		return
	}

	var in struct {
		ID          string `json:"id"`
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Password    string `json:"password"`
		GroupID     string `json:"group_id"`
		Enabled     bool   `json:"enabled"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	in.Username = strings.TrimSpace(in.Username)
	if err := config.ValidateUsername(in.Username); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	if strings.EqualFold(in.Username, cfg.Admin.User) {
		v1Error(w, 400, "子账号用户名不能与主管理员用户名冲突")
		return
	}
	groupExists := false
	for _, g := range mergedUserGroups(cfg) {
		if g.ID == in.GroupID {
			groupExists = true
			break
		}
	}
	if !groupExists {
		v1Error(w, 400, "所选用户组不存在")
		return
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	var pwHash string
	if in.Password != "" {
		if len(in.Password) < 8 {
			v1Error(w, 400, "成员登录密码长度不能少于 8 位")
			return
		}
		h, err := HashPassword(in.Password, 10)
		if err != nil {
			v1Error(w, 400, err.Error())
			return
		}
		pwHash = h
	}

	if r.Method == "POST" {
		if pwHash == "" {
			v1Error(w, 400, "新建成员必须设置不少于 8 位的登录密码")
			return
		}
		newUser := config.ConsoleUser{
			ID:           fmt.Sprintf("usr_%d", time.Now().UnixNano()),
			Username:     in.Username,
			DisplayName:  strings.TrimSpace(in.DisplayName),
			PasswordHash: pwHash,
			GroupID:      in.GroupID,
			Enabled:      in.Enabled,
			CreatedAt:    nowStr,
			UpdatedAt:    nowStr,
		}
		if err := s.mutate(func(c *config.Config) error {
			for _, u := range c.ConsoleUsers {
				if strings.EqualFold(u.Username, newUser.Username) {
					return fmt.Errorf("用户名 %s 已存在", newUser.Username)
				}
			}
			c.ConsoleUsers = append(c.ConsoleUsers, newUser)
			return nil
		}); err != nil {
			v1Error(w, 400, err.Error())
			return
		}
		if s.rt.Log() != nil {
			s.rt.Log().Write(audit.Event{Kind: "management", Action: "CONSOLE_USER_CREATE", Msg: fmt.Sprintf("user=%s group=%s", newUser.Username, newUser.GroupID)})
		}
		v1JSON(w, 200, "成员已创建", map[string]any{"id": newUser.ID, "username": newUser.Username})
		return
	}

	// PUT: update existing member
	if strings.TrimSpace(in.ID) == "" {
		v1Error(w, 400, "id is required for update")
		return
	}
	if err := s.mutate(func(c *config.Config) error {
		found := false
		for i := range c.ConsoleUsers {
			if c.ConsoleUsers[i].ID == in.ID {
				c.ConsoleUsers[i].Username = in.Username
				c.ConsoleUsers[i].DisplayName = strings.TrimSpace(in.DisplayName)
				c.ConsoleUsers[i].GroupID = in.GroupID
				c.ConsoleUsers[i].Enabled = in.Enabled
				c.ConsoleUsers[i].UpdatedAt = nowStr
				if pwHash != "" {
					c.ConsoleUsers[i].PasswordHash = pwHash
				}
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("未找到指定成员")
		}
		// Ensure uniqueness
		seen := make(map[string]bool)
		for _, u := range c.ConsoleUsers {
			low := strings.ToLower(u.Username)
			if seen[low] {
				return fmt.Errorf("用户名 %s 重复", u.Username)
			}
			seen[low] = true
		}
		return nil
	}); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "CONSOLE_USER_UPDATE", Msg: fmt.Sprintf("id=%s user=%s group=%s", in.ID, in.Username, in.GroupID)})
	}
	v1JSON(w, 200, "成员信息已更新", map[string]any{"id": in.ID, "username": in.Username})
}

// v1AuthCredentials handles PUT /api/v1/auth/credentials (admin updates own username and/or password).
func (s *Server) v1AuthCredentials(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "PUT") {
		return
	}
	cfg := s.rt.Config()
	if cfg == nil {
		v1Error(w, 500, "config unavailable")
		return
	}
	var in struct {
		CurrentPassword string `json:"current_password"`
		NewUsername     string `json:"new_username"`
		NewPassword     string `json:"new_password"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if strings.TrimSpace(in.CurrentPassword) == "" {
		v1Error(w, 400, "请输入当前管理员密码进行身份核验")
		return
	}
	if !VerifyPassword(cfg.Admin.Password, in.CurrentPassword) {
		v1Error(w, 403, "当前密码不正确")
		return
	}
	newUser := strings.TrimSpace(in.NewUsername)
	if newUser == "" {
		newUser = cfg.Admin.User
	} else if err := config.ValidateUsername(newUser); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	if newUser == cfg.Admin.User && in.NewPassword == "" {
		v1Error(w, 400, "请填写新的用户名或新的登录密码")
		return
	}

	var newHash string
	if in.NewPassword != "" {
		if len(in.NewPassword) < 8 {
			v1Error(w, 400, "新密码长度不能少于 8 位")
			return
		}
		h, err := HashPassword(in.NewPassword, 12)
		if err != nil {
			v1Error(w, 400, err.Error())
			return
		}
		newHash = h
	}

	oldUser := cfg.Admin.User
	if err := s.mutate(func(c *config.Config) error {
		c.Admin.User = newUser
		if newHash != "" {
			c.Admin.Password = newHash
			c.Admin.AllowPlain = false
		}
		return nil
	}); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{
			Kind:   "management",
			Action: "ADMIN_CREDENTIALS_UPDATE",
			Msg:    fmt.Sprintf("user_changed=%v old=%s new=%s password_changed=%v", oldUser != newUser, oldUser, newUser, newHash != ""),
		})
	}
	v1JSON(w, 200, "管理员凭据已更新，请使用新账号密码重新登录", map[string]any{
		"username":         newUser,
		"password_changed": newHash != "",
		"password_cipher":  classifyPasswordCipher(s.rt.Config().Admin.Password),
	})
}

// v1AuthVault handles GET /api/v1/auth/vault (military-grade password vault status).
func (s *Server) v1AuthVault(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET") {
		return
	}
	v1JSON(w, 200, "ok", buildVaultOverview(s.rt.Config()))
}

// v1AuthVaultUpgrade handles POST /api/v1/auth/vault/upgrade.
// Verifies the current root admin password and immediately re-seals it under
// the active military-grade $fbi-mil$v1$ Argon2id + Pepper + AES-256-GCM key.
func (s *Server) v1AuthVaultUpgrade(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "POST") {
		return
	}
	cfg := s.rt.Config()
	if cfg == nil {
		v1Error(w, 500, "config unavailable")
		return
	}
	var in struct {
		CurrentPassword string `json:"current_password"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if strings.TrimSpace(in.CurrentPassword) == "" {
		v1Error(w, 400, "请输入当前管理员密码以执行军工级重加密升级")
		return
	}
	if !VerifyPassword(cfg.Admin.Password, in.CurrentPassword) {
		v1Error(w, 403, "当前管理员密码校验失败")
		return
	}
	sealed, err := HashPassword(in.CurrentPassword, 12)
	if err != nil {
		v1Error(w, 500, "生成军工级加密信封失败: "+err.Error())
		return
	}
	if err := s.mutate(func(c *config.Config) error {
		c.Admin.Password = sealed
		c.Admin.AllowPlain = false
		return nil
	}); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{
			Kind:   "management",
			Action: "ADMIN_VAULT_UPGRADE",
			Msg:    fmt.Sprintf("user=%s cipher=military_argon2id_aead kid=%s", cfg.Admin.User, pwcrypto.Status().ActiveKeyID),
		})
	}
	v1JSON(w, 200, "管理员密码已升级至军工级加密存储（Argon2id 64MiB + HMAC-SHA512 Pepper + AES-256-GCM）", buildVaultOverview(s.rt.Config()))
}
