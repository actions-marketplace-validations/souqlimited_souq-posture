package collectors

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

type RepoFile struct {
	RelPath string
	Content string
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".idea": true,
	".vscode": true, ".terraform": true, ".jekyll-cache": true, "_site": true,
	"__pycache__": true, ".venv": true, "venv": true,
}

var skipExt = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true,
	".ico": true, ".pdf": true, ".zip": true, ".tar": true, ".gz": true,
	".tgz": true, ".jar": true, ".war": true, ".class": true, ".exe": true,
	".dll": true, ".so": true, ".dylib": true, ".bin": true, ".woff": true,
	".woff2": true, ".ttf": true, ".otf": true, ".eot": true, ".mp4": true,
	".mp3": true, ".mov": true, ".sqlite": true, ".db": true, ".pyc": true,
}

func WalkRepo(root string, excludes []string, maxFiles int, maxBytes int64) ([]RepoFile, []string, error) {
	if maxFiles <= 0 {
		maxFiles = 5000
	}
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, nil, fmt.Errorf("stat repo: %w", err)
	}
	var files []RepoFile
	var limitations []string
	if !info.IsDir() {
		content, skipped, err := readTextFile(root, maxBytes)
		if err != nil {
			return nil, nil, err
		}
		if skipped {
			limitations = append(limitations, "file skipped because it is binary or too large")
			return files, limitations, nil
		}
		return []RepoFile{{RelPath: filepath.Base(root), Content: content}}, limitations, nil
	}

	count := 0
	truncated := false
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			limitations = append(limitations, "could not read "+path+": "+walkErr.Error())
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == "." {
				return nil
			}
			if skipDirs[d.Name()] || excluded(rel, excludes) {
				return filepath.SkipDir
			}
			return nil
		}
		if excluded(rel, excludes) {
			return nil
		}
		if skipExt[strings.ToLower(filepath.Ext(path))] {
			return nil
		}
		if count >= maxFiles {
			truncated = true
			return fs.SkipAll
		}
		content, skipped, err := readTextFile(path, maxBytes)
		if err != nil {
			limitations = append(limitations, "could not read "+rel+": "+err.Error())
			return nil
		}
		if skipped {
			return nil
		}
		count++
		files = append(files, RepoFile{RelPath: rel, Content: content})
		return nil
	})
	if err != nil {
		return files, limitations, err
	}
	if truncated {
		limitations = append(limitations, fmt.Sprintf("file limit reached (%d files); remaining files were not scanned", maxFiles))
	}
	sort.Slice(files, func(i, j int) bool { return files[i].RelPath < files[j].RelPath })
	return files, limitations, nil
}

func readTextFile(path string, maxBytes int64) (string, bool, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", false, err
	}
	if st.Size() > maxBytes {
		return "", true, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false, err
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return "", true, nil
	}
	return string(data), false, nil
}

func excluded(rel string, excludes []string) bool {
	rel = filepath.ToSlash(rel)
	for _, ex := range excludes {
		ex = filepath.ToSlash(strings.TrimSpace(ex))
		if ex == "" {
			continue
		}
		if rel == ex || strings.HasPrefix(rel, strings.TrimSuffix(ex, "/")+"/") {
			return true
		}
		if ok, _ := filepath.Match(ex, filepath.Base(rel)); ok {
			return true
		}
	}
	return false
}
