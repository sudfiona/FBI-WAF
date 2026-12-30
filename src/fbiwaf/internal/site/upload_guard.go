package site

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"path"
	"strings"
)

// UploadFinding reports a malicious upload (double extension, polyglot, magic-byte spoof, SVG XSS).
type UploadFinding struct {
	RuleID   string
	Filename string
	Reason   string
}

var dangerousScriptExts = map[string]bool{
	".php": true, ".phtml": true, ".phar": true, ".php5": true, ".php7": true, ".pht": true,
	".jsp": true, ".jspx": true, ".asp": true, ".aspx": true, ".ashx": true, ".asmx": true,
	".cgi": true, ".pl": true, ".py": true, ".sh": true, ".bash": true, ".exe": true,
	".dll": true, ".bat": true, ".cmd": true, ".ps1": true, ".htaccess": true, ".user.ini": true,
}

var imageExts = map[string]bool{
	".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".webp": true, ".bmp": true, ".ico": true,
}

// InspectMultipartUploads performs deep magic-byte, polyglot, double-extension,
// and SVG XSS inspection on multipart/form-data file uploads.
func InspectMultipartUploads(contentType string, body []byte) *UploadFinding {
	if len(body) == 0 || !strings.Contains(strings.ToLower(contentType), "multipart/form-data") {
		return nil
	}
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil || params["boundary"] == "" {
		return nil
	}
	mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	for parts := 0; parts < 32; parts++ {
		part, err := mr.NextPart()
		if err != nil {
			break
		}
		fn := part.FileName()
		if fn == "" {
			_ = part.Close()
			continue
		}
		// Read up to 64 KiB of each uploaded file for magic-byte & polyglot inspection.
		head, _ := io.ReadAll(io.LimitReader(part, 64<<10))
		_ = part.Close()

		if f := inspectUploadedFile(fn, head); f != nil {
			return f
		}
	}
	return nil
}

func inspectUploadedFile(filename string, data []byte) *UploadFinding {
	// 1. Null-byte / control-char truncation attack (e.g. shell.php%00.jpg)
	if strings.ContainsAny(filename, "\x00\r\n") {
		return &UploadFinding{
			RuleID:   "upload/null_byte_filename",
			Filename: filename,
			Reason:   "上传文件名包含空字节或换行截断字符",
		}
	}
	// 2. Path traversal in upload filename
	if strings.Contains(filename, "..") || strings.ContainsAny(filename, `/\`) {
		base := path.Base(strings.ReplaceAll(filename, `\`, "/"))
		if base != filename && (strings.Contains(filename, "..") || strings.HasPrefix(filename, "/")) {
			return &UploadFinding{
				RuleID:   "upload/path_traversal_filename",
				Filename: filename,
				Reason:   "上传文件名包含路径穿越序列",
			}
		}
	}

	lowName := strings.ToLower(strings.TrimSpace(path.Base(strings.ReplaceAll(filename, `\`, "/"))))
	ext := strings.ToLower(path.Ext(lowName))

	// 3. Direct executable / server-side script upload or double-extension attack (e.g. a.php.jpg)
	if dangerousScriptExts[ext] || lowName == ".htaccess" || lowName == ".user.ini" {
		return &UploadFinding{
			RuleID:   "upload/executable_extension",
			Filename: filename,
			Reason:   "禁止上传可执行脚本或服务器配置文件: " + ext,
		}
	}
	if segs := strings.Split(lowName, "."); len(segs) >= 3 {
		for _, mid := range segs[1 : len(segs)-1] {
			if dangerousScriptExts["."+mid] {
				return &UploadFinding{
					RuleID:   "upload/double_extension",
					Filename: filename,
					Reason:   "拦截双扩展名恶意脚本伪装上传: " + lowName,
				}
			}
		}
	}

	// 4. SVG XSS payload detection (even when Content-Type claims image/svg+xml)
	lowData := bytes.ToLower(data)
	if ext == ".svg" || bytes.Contains(lowData[:min(len(lowData), 512)], []byte("<svg")) {
		if bytes.Contains(lowData, []byte("<script")) ||
			bytes.Contains(lowData, []byte("javascript:")) ||
			bytes.Contains(lowData, []byte("onload=")) ||
			bytes.Contains(lowData, []byte("onerror=")) ||
			bytes.Contains(lowData, []byte("<foreignobject")) {
			return &UploadFinding{
				RuleID:   "upload/svg_xss",
				Filename: filename,
				Reason:   "拦截 SVG 矢量图内嵌脚本（Stored XSS）",
			}
		}
	}

	// 5. Magic-byte / Polyglot webshell detection inside claimed images or documents
	if len(data) >= 4 {
		// Detect native binaries (ELF / PE-MZ / Mach-O / Shebang) disguised as image/doc
		isELF := bytes.HasPrefix(data, []byte{0x7f, 'E', 'L', 'F'})
		isPE := bytes.HasPrefix(data, []byte{'M', 'Z'}) && (ext != ".zip")
		isShebang := bytes.HasPrefix(bytes.TrimSpace(data), []byte("#!/"))
		if (imageExts[ext] || ext == ".pdf" || ext == ".txt" || ext == ".csv") && (isELF || isPE || isShebang) {
			return &UploadFinding{
				RuleID:   "upload/magic_byte_spoof",
				Filename: filename,
				Reason:   "上传文件魔数与扩展名不匹配（可执行二进制伪装上传）",
			}
		}
		// Polyglot webshell markers embedded in image/doc uploads (GIF89a<?php eval(...)?>)
		if imageExts[ext] || ext == ".pdf" || ext == ".txt" || ext == ".xml" {
			for _, marker := range [][]byte{
				[]byte("<?php"),
				[]byte("<?="),
				[]byte("<%@"),
				[]byte("<%="),
				[]byte("<jsp:scriptlet"),
				[]byte("eval($_"),
				[]byte("system($_"),
				[]byte("shell_exec("),
				[]byte("passthru("),
			} {
				if bytes.Contains(lowData, marker) {
					return &UploadFinding{
						RuleID:   "upload/polyglot_webshell",
						Filename: filename,
						Reason:   "拦截图片/文档多态木马（Polyglot Webshell）上传",
					}
				}
			}
		}
		// Strict magic-byte check for claimed image extensions
		if imageExts[ext] && !matchesImageMagic(ext, data) {
			return &UploadFinding{
				RuleID:   "upload/image_magic_mismatch",
				Filename: filename,
				Reason:   "上传图片文件头（Magic Bytes）校验不通过，疑似伪造文件",
			}
		}
	}
	return nil
}

func matchesImageMagic(ext string, data []byte) bool {
	switch ext {
	case ".jpg", ".jpeg":
		return len(data) >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF
	case ".png":
		return len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'})
	case ".gif":
		return len(data) >= 6 && (bytes.HasPrefix(data, []byte("GIF87a")) || bytes.HasPrefix(data, []byte("GIF89a")))
	case ".webp":
		return len(data) >= 12 && bytes.HasPrefix(data, []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP"))
	case ".bmp":
		return len(data) >= 2 && data[0] == 'B' && data[1] == 'M'
	case ".ico":
		return len(data) >= 4 && data[0] == 0x00 && data[1] == 0x00 && (data[2] == 0x01 || data[2] == 0x02) && data[3] == 0x00
	default:
		return true
	}
}
