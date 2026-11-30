// Package main provides the i18n translation verification and JS bundle generation utility.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"text/template"
	"time"

	"github.com/mitchellh/hashstructure/v2"
	"github.com/sirupsen/logrus"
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

func initApp() error {
	if err := parseFlags(os.Args[1:]); err != nil {
		return err
	}

	l, err := logrus.ParseLevel(cfg.LogLevel)
	if err != nil {
		return fmt.Errorf("parsing log-level: %w", err)
	}
	logrus.SetLevel(l)

	return nil
}

func buildCompleteRenderTF(tf translationFile) translationFile {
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
			logrus.WithFields(logrus.Fields{
				"lang":    lang,
				"missing": len(missing),
			}).Warn("omitting incomplete (<100%) translation from rendered JS")
		}
	}
	renderTF.Translations[tf.Reference.LanguageKey] = &tf.Reference
	return renderTF
}

func main() {
	var err error
	if err = initApp(); err != nil {
		logrus.WithError(err).Fatal("initializing app")
	}

	if cfg.VersionAndExit {
		logrus.WithField("version", version).Info("translate")
		os.Exit(0)
	}

	logrus.Info("loading translations...")

	tf, err := loadTranslationFile()
	if err != nil {
		logrus.WithError(err).Fatal("loading translation file")
	}

	tfHash, err := hashstructure.Hash(tf, hashstructure.FormatV2, nil)
	if err != nil {
		logrus.WithError(err).Fatal("hashing source translations")
	}

	if cfg.AutoTranslate {
		logrus.Info("auto-translating new strings...")

		if err = autoTranslate(&tf); err != nil {
			logrus.WithError(err).Fatal("adding missing translations")
		}
	}

	if cfg.Verify {
		logrus.Info("verify translation file...")

		if err = verify(tf); err != nil {
			logrus.WithError(err).Fatal("verifying translations")
		}
	}

	tfHashNew, err := hashstructure.Hash(tf, hashstructure.FormatV2, nil)
	if err != nil {
		logrus.WithError(err).Fatal("hashing processed translations")
	}

	if tfHash != tfHashNew {
		logrus.Info("saving translation file...")
		if err = saveTranslationFile(tf); err != nil {
			logrus.WithError(err).Fatal("saving translation file")
		}
	}

	logrus.Info("updating JS embedded translations...")

	if err = renderJSFile(buildCompleteRenderTF(tf)); err != nil {
		logrus.WithError(err).Fatal("rendering JS output")
	}
}

func autoTranslate(tf *translationFile) error {
	if cfg.DeeplAPIKey == "" {
		logrus.Warn("missing DeepL API key, skipping translation of new strings")
		return nil
	}

	// Collect keys to translate
	var keys []string
	for key := range tf.Reference.Translations {
		keys = append(keys, key)
	}

	for lang := range tf.Translations {
		if tf.Translations[lang].DeeplLanguage == "" {
			logrus.WithField("lang", lang).Warn("missing DeepL language, skipping")
			continue
		}

		for _, key := range keys {
			if err := autoTranslateKeyForLang(tf, lang, key); err != nil {
				return fmt.Errorf("translating %s:%s: %w", lang, key, err)
			}
		}
	}

	return nil
}

func autoTranslateKeyForLang(tf *translationFile, lang, key string) (err error) {
	if tf.Translations[lang].Translations[key] != nil {
		// There is something, we assume that's fine, might miss out newly
		// added strings in a slice - we care about that when we need to
		return nil
	}

	logrus.WithFields(logrus.Fields{
		"lang": lang,
		"key":  key,
	}).Info("fetching translation...")

	if tf.Translations[lang].Translations == nil {
		tf.Translations[lang].Translations = make(map[string]any)
	}

	switch typedSrc := tf.Reference.Translations[key].(type) {
	case string:
		if tf.Translations[lang].Translations[key], err = fetchTranslation(
			tf.Reference.DeeplLanguage,
			tf.Translations[lang].DeeplLanguage,
			typedSrc,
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

func fetchTranslation(srcLang, destLang, text string) (string, error) {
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
			logrus.WithError(err).Error("closing response body (leaked fd)")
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

func renderJSFile(tf translationFile) error {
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
			logrus.WithError(closeErr).Warn("closing temp js output file")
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

func saveTranslationFile(tf translationFile) error {
	f, err := os.Create(cfg.TranslationFile + ".tmp")
	if err != nil {
		return fmt.Errorf("creating tempfile: %w", err)
	}

	encoder := yaml.NewEncoder(f)
	encoder.SetIndent(2)

	if err = encoder.Encode(tf); err != nil {
		if closeErr := f.Close(); closeErr != nil {
			logrus.WithError(closeErr).Warn("closing temp translation file")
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
