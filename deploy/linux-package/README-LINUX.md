# FBI-WAF Linux 安装与运维指南

## 1. 一键安装

将安装包上传到 Linux 服务器后执行：

```bash
tar -xzf fbi-waf-1.5.6-linux-amd64.tar.gz   # ARM64 请使用 arm64 包
cd fbi-waf-1.5.6-linux-amd64
sudo ./install.sh
```

常用可选参数：
- `--admin-listen 0.0.0.0:9443`：自定义控制台 HTTPS 监听地址与端口
- `--console-host waf.example.com`：指定写入自签证书 SAN 的域名或公网 IP
- `--admin-user admin --admin-pass 'YourStrongPass!'`：自定义管理员账号密码（缺省自动生成 16 位强随机密码）
- `--http-port 80 --https-port 443`：指定数据面监听端口
- `--offline`：离线内网环境安装（不联网安装依赖）

安装完成后会自动打印 **HTTPS 控制台地址、管理员账号、管理员密码、API Token**，并备份到 `/etc/fbi-waf/credentials.txt`（权限 `600`，仅 root 可读）。

## 2. 更换控制台 HTTPS 证书（支持热加载）

安装默认生成 RSA-3072 自签 HTTPS 证书（含服务器 IP + `localhost` SAN）。用户可随时使用自有 CA / Let's Encrypt 证书替换：

```bash
sudo fbiwaf-cert replace --cert /path/to/fullchain.pem --key /path/to/privkey.pem
```

- 自动校验证书与私钥是否匹配，自动备份旧证书；
- **无需重启服务**，FBI-WAF 控制台会在 2 秒内自动热加载新证书。

查看当前证书信息或重新生成自签证书：

```bash
sudo fbiwaf-cert info
sudo fbiwaf-cert selfsign --domain waf.example.com --ip 1.2.3.4
```

## 3. 忘记密码？通过 SSH 一键重置管理员密码

```bash
# 方式一：自动生成 16 位强随机密码并重启生效
sudo fbiwaf-reset-password

# 方式二：交互式安全输入（不回显、不留 shell 历史）
sudo fbiwaf-reset-password --interactive

# 方式三：直接指定新用户名与密码
sudo fbiwaf-reset-password --user admin --password 'YourNewStrongPass!2026'
```

## 4. 服务管理与卸载

```bash
sudo systemctl status fbi-waf
sudo systemctl restart fbi-waf
sudo journalctl -u fbi-waf -f

# 卸载（保留配置与日志；加 --purge 彻底清除）
sudo /opt/fbi-waf/bin/fbiwaf-uninstall
```
