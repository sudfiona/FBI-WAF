package main

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"fbiwaf/internal/admin"
	"fbiwaf/internal/config"
	"fbiwaf/internal/pwcrypto"
)

const randomPassAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^&*"

// generateRandomPassword returns a cryptographically random password of length n.
func generateRandomPassword(n int) (string, error) {
	if n < 12 {
		n = 16
	}
	var b strings.Builder
	b.Grow(n)
	max := big.NewInt(int64(len(randomPassAlphabet)))
	for i := 0; i < n; i++ {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b.WriteByte(randomPassAlphabet[idx.Int64()])
	}
	return b.String(), nil
}

// resetAdminPassword loads cfgPath, updates the admin password (and optionally username)
// with a military-grade Argon2id+Pepper+AES-256-GCM envelope, disables allow_plain,
// and atomically saves the config.
func resetAdminPassword(cfgPath, newUser, newPass string, cost int) (finalUser string, finalPass string, err error) {
	vaultDir := strings.TrimSpace(os.Getenv("FBIWAF_DATA_DIR"))
	if vaultDir == "" {
		cfgDir := filepath.Dir(cfgPath)
		if cfgDir != "" && cfgDir != "." {
			vaultDir = filepath.Join(cfgDir, "data")
		} else {
			vaultDir = "data"
		}
	}
	if err := pwcrypto.Init(vaultDir); err != nil {
		return "", "", fmt.Errorf("初始化军工级密码保险箱密钥失败: %w", err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return "", "", fmt.Errorf("加载配置文件失败: %w", err)
	}

	user := strings.TrimSpace(newUser)
	if user != "" {
		if err := config.ValidateUsername(user); err != nil {
			return "", "", fmt.Errorf("新用户名无效: %w", err)
		}
		cfg.Admin.User = user
	}
	if strings.TrimSpace(cfg.Admin.User) == "" {
		cfg.Admin.User = "admin"
	}

	pass := newPass
	if pass == "" {
		pass, err = generateRandomPassword(16)
		if err != nil {
			return "", "", fmt.Errorf("生成随机强密码失败: %w", err)
		}
	}
	if len(pass) < 8 {
		return "", "", fmt.Errorf("新密码长度不能少于 8 位")
	}

	hash, err := admin.HashPassword(pass, cost)
	if err != nil {
		return "", "", fmt.Errorf("生成 bcrypt 密码哈希失败: %w", err)
	}
	cfg.Admin.Password = hash
	cfg.Admin.AllowPlain = false

	if err := config.Save(cfg, cfgPath); err != nil {
		return "", "", fmt.Errorf("写入配置文件失败: %w", err)
	}
	return cfg.Admin.User, pass, nil
}
