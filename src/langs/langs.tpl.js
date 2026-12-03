// Auto-Generated, do not edit!

const switchFormal = (formal, informal) =>
  window.useFormalLanguage ? formal : informal

export default {
{{- range $lang, $translation := .Translations }}
{{- if .FormalTranslations }}
  '{{ $lang }}': switchFormal(
    {{ mustMergeOverwrite (dict) .Translations .FormalTranslations | mustToJson }},
    {{ .Translations | mustToJson }},
  ),
{{- else }}
  '{{ $lang }}': {{ .Translations | mustToJson }},
{{- end }}
{{- end }}
}
