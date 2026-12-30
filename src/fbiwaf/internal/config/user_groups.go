package config

import (
	"fmt"
	"regexp"
	"strings"
)

// PermissionDef describes one granular console permission.
type PermissionDef struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Group string `json:"group"`
}

// PermissionCatalog returns all supported granular console permissions.
func PermissionCatalog() []PermissionDef {
	return []PermissionDef{
		{Key: "dashboard:read", Label: "安全总览查看", Group: "监控态势"},
		{Key: "analytics:read", Label: "流量分析与态势大屏", Group: "监控态势"},
		{Key: "sites:read", Label: "业务站点查看", Group: "站点与证书"},
		{Key: "sites:write", Label: "业务站点增删改", Group: "站点与证书"},
		{Key: "certs:manage", Label: "HTTPS 证书申请与更换", Group: "站点与证书"},
		{Key: "rules:read", Label: "规则与语义模块查看", Group: "防护策略"},
		{Key: "rules:write", Label: "自定义规则与语义配置", Group: "防护策略"},
		{Key: "traffic:manage", Label: "流量防护 / 限频 / 护网模式", Group: "防护策略"},
		{Key: "intel:manage", Label: "开源威胁情报与 IP 组", Group: "防护策略"},
		{Key: "alerts:read", Label: "安全告警与证据查看", Group: "运营处置"},
		{Key: "alerts:handle", Label: "告警处置与样本反馈", Group: "运营处置"},
		{Key: "users:manage", Label: "用户组与成员管理", Group: "系统治理"},
		{Key: "system:manage", Label: "系统设置与运维外发", Group: "系统治理"},
		{Key: "config:export", Label: "配置导出与自检诊断", Group: "系统治理"},
	}
}

// UserGroup defines a role/permission group for console members.
type UserGroup struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Permissions []string `json:"permissions"`
	BuiltIn     bool     `json:"built_in,omitempty"`
}

// ConsoleUser represents one console member bound to a UserGroup.
type ConsoleUser struct {
	ID           string `json:"id"`
	Username     string `json:"username"`
	DisplayName  string `json:"display_name,omitempty"`
	PasswordHash string `json:"password_hash,omitempty"`
	GroupID      string `json:"group_id"`
	Enabled      bool   `json:"enabled"`
	CreatedAt    string `json:"created_at,omitempty"`
	UpdatedAt    string `json:"updated_at,omitempty"`
}

// DefaultUserGroups returns the 4 built-in standard RBAC user groups.
func DefaultUserGroups() []UserGroup {
	allPerms := make([]string, 0, len(PermissionCatalog()))
	for _, p := range PermissionCatalog() {
		allPerms = append(allPerms, p.Key)
	}
	return []UserGroup{
		{
			ID:          "grp_super_admin",
			Name:        "超级管理员",
			Description: "拥有控制台全部管理与安全配置权限",
			Permissions: allPerms,
			BuiltIn:     true,
		},
		{
			ID:          "grp_sec_ops",
			Name:        "安全运维组",
			Description: "负责站点接入、证书、规则策略、流量防护与告警处置",
			Permissions: []string{"dashboard:read", "analytics:read", "sites:read", "sites:write", "certs:manage", "rules:read", "rules:write", "traffic:manage", "intel:manage", "alerts:read", "alerts:handle"},
			BuiltIn:     true,
		},
		{
			ID:          "grp_auditor",
			Name:        "安全审计组",
			Description: "只读查看告警证据、规则配置、站点状态并导出合规报表",
			Permissions: []string{"dashboard:read", "analytics:read", "sites:read", "rules:read", "alerts:read", "config:export"},
			BuiltIn:     true,
		},
		{
			ID:          "grp_readonly",
			Name:        "只读观察组",
			Description: "仅可浏览安全总览、流量态势与站点列表，不可执行变更",
			Permissions: []string{"dashboard:read", "analytics:read", "sites:read"},
			BuiltIn:     true,
		},
	}
}

var validConsoleUserRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{1,63}$`)

// ValidateUsername checks whether a console/admin username is safe and valid.
func ValidateUsername(name string) error {
	name = strings.TrimSpace(name)
	if !validConsoleUserRe.MatchString(name) {
		return fmt.Errorf("用户名格式无效：需为 2-64 位字母/数字开头，可含 _ . @ -")
	}
	return nil
}

// ValidPermissionSet returns a lookup map of all legal permission keys.
func ValidPermissionSet() map[string]bool {
	m := make(map[string]bool, len(PermissionCatalog()))
	for _, p := range PermissionCatalog() {
		m[p.Key] = true
	}
	return m
}
