package main

import (
	"errors"
	"log/slog"
	"regexp"
	"sort"
)

var langKeyFormat = regexp.MustCompile(`^[a-z]{2}(-[A-Z]{2})?$`)

func verify(tf translationFile, logger *slog.Logger) error {
	if !langKeyFormat.MatchString(tf.Reference.LanguageKey) {
		return errors.New("reference contains invalid languageKey")
	}

	if len(tf.Reference.Translations) == 0 {
		return errors.New("reference does not contain translations")
	}

	logger.Info("found translation keys in reference", "count", len(tf.Reference.Translations))

	if tf.Reference.FormalTranslations != nil {
		if verifyTranslationKeys(
			logger,
			tf.Reference.FormalTranslations,
			tf.Reference.Translations,
			false,
		) {
			return errors.New("reference contains error in formalTranslations")
		}
	}

	var hadErrors bool
	for lk, tm := range tf.Translations {
		langLogger := logger.With("lang", lk)
		langLogger.Info("validating language...")

		if !langKeyFormat.MatchString(lk) {
			hadErrors = true
			langLogger.Error("language key is invalid")
		}

		if tm.DeeplLanguage == "" {
			langLogger.Info("no deeplLanguage is set")
		}

		hadErrors = hadErrors || verifyTranslationKeys(
			langLogger,
			tm.Translations,
			tf.Reference.Translations,
			true,
		)
		hadErrors = hadErrors || verifyTranslationKeys(
			langLogger,
			tm.FormalTranslations,
			tf.Reference.Translations,
			false,
		)
	}

	if hadErrors {
		return errors.New("translation file has errors")
	}
	return nil
}

//revive:disable-next-line:flag-parameter // just enables logging
func verifyTranslationKeys(logger *slog.Logger, t, ref translation, warnMissing bool) (hadErrors bool) {
	missing, extra, wrongType := t.GetErrorKeys(ref)

	sort.Strings(extra)
	sort.Strings(missing)
	sort.Strings(wrongType)

	for _, k := range extra {
		logger.Error("extra key found", "translation_key", k)
	}

	for _, k := range wrongType {
		logger.Error("key has invalid type", "translation_key", k)
	}

	if warnMissing {
		for _, k := range missing {
			logger.Warn("missing translation", "translation_key", k)
		}
	}

	return len(extra)+len(wrongType) > 0
}
