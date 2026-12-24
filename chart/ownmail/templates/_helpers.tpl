{{- define "ownmail.name" -}}
{{- if contains "ownmail" .Release.Name }}{{ .Release.Name | trunc 50 | trimSuffix "-" }}{{ else }}{{ printf "%s-ownmail" .Release.Name | trunc 50 | trimSuffix "-" }}{{ end }}
{{- end }}
{{- define "ownmail.select" -}}
app.kubernetes.io/name: ownmail
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
{{- define "ownmail.labels" -}}
{{ include "ownmail.select" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end }}
{{- define "ownmail.tls" -}}
{{- if .Values.certManager.issuer }}{{ include "ownmail.name" . }}-tls{{ else }}{{ .Values.tlsSecret }}{{ end }}
{{- end }}
