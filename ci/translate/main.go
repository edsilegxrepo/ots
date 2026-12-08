// Package main provides the i18n translation verification and JS bundle generation utility.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	// nosemgrep: go.lang.security.audit.xss.import-text-template.import-text-template
	"text/template"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/edsilegxrepo/ots/pkg/tplfunc"
)

const deeplRequestTimeout = 10 * time.Second

var (
	cfg = struct {
		AutoTranslate    bool
		DeeplAPIEndpoint string
		DeeplAPIKey      string
		IssueFile        string
		OutputFile       string
		Template         string
		TranslationFile  string
		LogLevel         string
		Verify           bool
		VersionAndExit   bool
		WriteIssueFile   bool
	}{}

	version = "dev"
)

func parseFlags(args []string) error {
	fs := flag.NewFlagSet("translate", flag.ContinueOnError)
	fs.BoolVar(&cfg.AutoTranslate, "auto-translate", getEnvOrDefaultBool("AUTO_TRANSLATE", false), "Enable auto-translation through DeepL")
	fs.StringVar(&cfg.DeeplAPIEndpoint, "deepl-api-endpoint", getEnvOrDefault("DEEPL_API_ENDPOINT", "https://api-free.deepl.com/v2/translate"), "DeepL API endpoint")
	fs.StringVar(&cfg.DeeplAPIKey, "deepl-api-key", getEnvOrDefault("DEEPL_API_KEY", ""), "API key for DeepL")
	fs.StringVar(&cfg.IssueFile, "issue-file", getEnvOrDefault("ISSUE_FILE", "translate-issue.md"), "Where to create translate issue")
	fs.StringVar(&cfg.OutputFile, "output-file", getEnvOrDefault("OUTPUT_FILE", "src/langs/langs.js"), "Where to put rendered translations")
	fs.StringVar(&cfg.OutputFile, "o", getEnvOrDefault("OUTPUT_FILE", "src/langs/langs.js"), "Where to put rendered translations (shorthand)")
	fs.StringVar(&cfg.Template, "template", getEnvOrDefault("TEMPLATE", "src/langs/langs.tpl.js"), "Template JS file")
	fs.StringVar(&cfg.TranslationFile, "translation-file", getEnvOrDefault("TRANSLATION_FILE", "i18n.yaml"), "File for translations")
	fs.StringVar(&cfg.TranslationFile, "t", getEnvOrDefault("TRANSLATION_FILE", "i18n.yaml"), "File for translations (shorthand)")
	fs.StringVar(&cfg.LogLevel, "log-level", getEnvOrDefault("LOG_LEVEL", "info"), "Log level")
	fs.BoolVar(&cfg.Verify, "verify", getEnvOrDefaultBool("VERIFY", true), "Run verification against translation file")
	fs.BoolVar(&cfg.VersionAndExit, "version", false, "Prints version information and exits")
	fs.BoolVar(&cfg.WriteIssueFile, "write-issue-file", getEnvOrDefaultBool("WRITE_ISSUE_FILE", false), "Generates issue body for missing translations")

	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("parsing flags: %w", err)
	}
	return nil
}

func getEnvOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvOrDefaultBool(key string, fallback bool) bool {
	if v := os.Getenv(key); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return fallback
}

func parseLogLevel(level string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug", "trace":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error", "fatal", "panic":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("not a valid log level: %q", level)
	}
}

func initApp() (*slog.Logger, error) {
	if err := parseFlags(os.Args[1:]); err != nil {
		return nil, err
	}

	level, err := parseLogLevel(cfg.LogLevel)
	if err != nil {
		return nil, fmt.Errorf("parsing log-level: %w", err)
	}

	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})), nil
}

func buildCompleteRenderTF(tf translationFile, logger *slog.Logger) translationFile {
	// Omit incomplete (<100%) translations from JS output while preserving all languages in i18n.yaml
	renderTF := translationFile{
		Reference:    tf.Reference,
		Translations: make(map[string]*translationMapping, len(tf.Translations)+1),
	}
	for lang, tm := range tf.Translations {
		missing, extra, wrongType := tm.Translations.GetErrorKeys(tf.Reference.Translations)
		if len(missing) == 0 && len(extra) == 0 && len(wrongType) == 0 {
			renderTF.Translations[lang] = tm
		} else {
			logger.Warn("omitting incomplete (<100%) translation from rendered JS",
				"lang", lang,
				"missing", len(missing),
			)
		}
	}
	renderTF.Translations[tf.Reference.LanguageKey] = &tf.Reference
	return renderTF
}

func run(logger *slog.Logger) error {
	if cfg.VersionAndExit {
		logger.Info("translate", "version", version)
		return nil
	}

	logger.Info("loading translations...")

	tf, err := loadTranslationFile()
	if err != nil {
		return fmt.Errorf("loading translation file: %w", err)
	}

	tfHash, err := hashTranslationFile(tf)
	if err != nil {
		return fmt.Errorf("hashing source translations: %w", err)
	}

	if cfg.AutoTranslate {
		logger.Info("auto-translating new strings...")

		if err = autoTranslate(&tf, logger); err != nil {
			return fmt.Errorf("adding missing translations: %w", err)
		}
	}

	if cfg.Verify {
		logger.Info("verify translation file...")

		if err = verify(tf, logger); err != nil {
			return fmt.Errorf("verifying translations: %w", err)
		}
	}

	tfHashNew, err := hashTranslationFile(tf)
	if err != nil {
		return fmt.Errorf("hashing processed translations: %w", err)
	}

	if tfHash != tfHashNew {
		logger.Info("saving translation file...")
		if err = saveTranslationFile(tf, logger); err != nil {
			return fmt.Errorf("saving translation file: %w", err)
		}
	}

	logger.Info("updating JS embedded translations...")

	if err = renderJSFile(buildCompleteRenderTF(tf, logger), logger); err != nil {
		return fmt.Errorf("rendering JS output: %w", err)
	}

	return nil
}

func main() {
	logger, err := initApp()
	if err != nil {
		slog.New(slog.NewTextHandler(os.Stderr, nil)).Error("initializing app", "error", err)
		os.Exit(1)
	}

	if err = run(logger); err != nil {
		logger.Error("translate command failed", "error", err)
		os.Exit(1)
	}
}

func autoTranslate(tf *translationFile, logger *slog.Logger) error {
	if cfg.DeeplAPIKey == "" {
		logger.Warn("missing DeepL API key, skipping translation of new strings")
		return nil
	}

	// Collect keys to translate
	var keys []string
	for key := range tf.Reference.Translations {
		keys = append(keys, key)
	}

	for lang := range tf.Translations {
		if tf.Translations[lang].DeeplLanguage == "" {
			logger.Warn("missing DeepL language, skipping", "lang", lang)
			continue
		}

		for _, key := range keys {
			if err := autoTranslateKeyForLang(tf, lang, key, logger); err != nil {
				return fmt.Errorf("translating %s:%s: %w", lang, key, err)
			}
		}
	}

	return nil
}

func autoTranslateKeyForLang(tf *translationFile, lang, key string, logger *slog.Logger) (err error) {
	if tf.Translations[lang].Translations[key] != nil {
		// There is something, we assume that's fine, might miss out newly
		// added strings in a slice - we care about that when we need to
		return nil
	}

	logger.Info("fetching translation...", "lang", lang, "key", key)

	if tf.Translations[lang].Translations == nil {
		tf.Translations[lang].Translations = make(map[string]any)
	}

	switch typedSrc := tf.Reference.Translations[key].(type) {
	case string:
		if tf.Translations[lang].Translations[key], err = fetchTranslation(
			tf.Reference.DeeplLanguage,
			tf.Translations[lang].DeeplLanguage,
			typedSrc,
			logger,
		); err != nil {
			return fmt.Errorf("translating %s:%s: %w", lang, key, err)
		}

	case []any:
		var ts []string
		for _, str := range typedSrc {
			tStr, err := fetchTranslation(
				tf.Reference.DeeplLanguage,
				tf.Translations[lang].DeeplLanguage,
				str.(string),
				logger,
			)
			if err != nil {
				return fmt.Errorf("translating %s:%s: %w", lang, key, err)
			}
			ts = append(ts, tStr)
		}
		tf.Translations[lang].Translations[key] = ts

	default:
		return fmt.Errorf("unexpected translation type %T", tf.Reference.Translations[key])
	}

	return nil
}

func fetchTranslation(srcLang, destLang, text string, logger *slog.Logger) (string, error) {
	params := url.Values{}
	params.Set("text", text)
	params.Set("source_lang", strings.ToUpper(srcLang))
	params.Set("target_lang", strings.ToUpper(destLang))
	params.Set("tag_handling", "html")

	ctx, cancel := context.WithTimeout(context.Background(), deeplRequestTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.DeeplAPIEndpoint, strings.NewReader(params.Encode()))
	if err != nil {
		return "", fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Authorization", strings.Join([]string{"DeepL-Auth-Key", cfg.DeeplAPIKey}, " "))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := http.DefaultClient.Do(req) //#nosec:G704 // False Positive
	if err != nil {
		return "", fmt.Errorf("executing request: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			logger.Error("closing response body (leaked fd)", "error", err)
		}
	}()

	var payload struct {
		Translations []struct {
			Text string `json:"text"`
		} `json:"translations"`
	}

	if err = json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return "", fmt.Errorf("decoding DeepL response: %w", err)
	}

	if l := len(payload.Translations); l != 1 {
		return "", fmt.Errorf("unexpected number of translations: %d", l)
	}

	return payload.Translations[0].Text, nil
}

func loadTranslationFile() (translationFile, error) {
	var tf translationFile
	f, err := os.Open(cfg.TranslationFile)
	if err != nil {
		return tf, fmt.Errorf("opening translation file: %w", err)
	}
	defer f.Close() //nolint:errcheck // Short-lived fd-leak

	decoder := yaml.NewDecoder(f)
	decoder.KnownFields(true)

	if err = decoder.Decode(&tf); err != nil {
		return tf, fmt.Errorf("decoding translation file: %w", err)
	}

	return tf, nil
}

func renderJSFile(tf translationFile, logger *slog.Logger) error {
	jsTemplate, err := os.ReadFile(cfg.Template)
	if err != nil {
		return fmt.Errorf("reading template file: %w", err)
	}

	tpl, err := template.New("js").Funcs(tplfunc.FuncMap()).Parse(string(jsTemplate))
	if err != nil {
		return fmt.Errorf("parsing template: %w", err)
	}

	f, err := os.Create(cfg.OutputFile + ".tmp")
	if err != nil {
		return fmt.Errorf("creating tempfile: %w", err)
	}

	if err = tpl.Execute(f, tf); err != nil {
		if closeErr := f.Close(); closeErr != nil {
			logger.Warn("closing temp js output file", "error", closeErr)
		}
		return fmt.Errorf("rendering js template: %w", err)
	}

	if err = f.Close(); err != nil {
		return fmt.Errorf("closing temp js output file: %w", err)
	}

	if err = os.Rename(cfg.OutputFile+".tmp", cfg.OutputFile); err != nil {
		return fmt.Errorf("moving file in place: %w", err)
	}

	return nil
}

func saveTranslationFile(tf translationFile, logger *slog.Logger) error {
	f, err := os.Create(cfg.TranslationFile + ".tmp")
	if err != nil {
		return fmt.Errorf("creating tempfile: %w", err)
	}

	encoder := yaml.NewEncoder(f)
	encoder.SetIndent(2)

	if err = encoder.Encode(tf); err != nil {
		if closeErr := f.Close(); closeErr != nil {
			logger.Warn("closing temp translation file", "error", closeErr)
		}
		return fmt.Errorf("encoding translation file: %w", err)
	}

	if err = f.Close(); err != nil {
		return fmt.Errorf("closing temp translation file: %w", err)
	}

	if err = os.Rename(cfg.TranslationFile+".tmp", cfg.TranslationFile); err != nil {
		return fmt.Errorf("moving file in place: %w", err)
	}

	return nil
}

func hashTranslationFile(tf translationFile) ([sha256.Size]byte, error) {
	encoded, err := json.Marshal(tf)
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("marshaling translation file for hashing: %w", err)
	}
	return sha256.Sum256(encoded), nil
}
