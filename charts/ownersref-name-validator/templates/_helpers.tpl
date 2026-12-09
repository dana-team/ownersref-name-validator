{{- define "orv.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "orv.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- include "orv.name" . }}
{{- end }}
{{- end }}

{{- define "orv.selectorLabels" -}}
app.kubernetes.io/name: {{ include "orv.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "orv.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{ include "orv.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
CEL: true when every ownerReferences[].name is a valid object name. The VAP
uses it as its validation; the webhook's matchCondition is its negation.
*/}}
{{- define "orv.cel.ownerRefsValid" -}}
!has(object.metadata) || !has(object.metadata.ownerReferences) || object.metadata.ownerReferences.all(o, !o.name.contains('/') && !o.name.contains('%') && o.name != '.' && o.name != '..')
{{- end }}

{{/* CEL: true when the request comes from a garbage-collector identity. */}}
{{- define "orv.cel.isGC" -}}
{{- $users := list }}
{{- range .Values.policy.gcUsernames }}{{ $users = append $users (printf "'%s'" .) }}{{ end -}}
request.userInfo.username in [{{ join ", " $users }}]
{{- end }}

{{/* VAP validationActions for a policy action (deny | warn | audit). */}}
{{- define "orv.validationActions" -}}
{{- if eq . "warn" }}["Audit", "Warn"]
{{- else if eq . "audit" }}["Audit"]
{{- else }}["Deny"]
{{- end }}
{{- end }}

{{- define "orv.ownerRefMessage" -}}
ownerReferences[].name must be a valid object name (no '/', '%', '.', '..')
{{- end }}

{{- define "orv.gcProxyMessage" -}}
the garbage collector does not use proxy subresources
{{- end }}

{{/* Whether to render webhook matchConditions. */}}
{{- define "orv.matchConditions" -}}
{{- $mc := toString .Values.webhook.matchConditions }}
{{- if eq $mc "auto" }}
{{- if semverCompare ">=1.28.0-0" .Capabilities.KubeVersion.Version }}true{{ end }}
{{- else if eq $mc "true" }}true
{{- else if ne $mc "false" }}
{{- fail (printf "webhook.matchConditions must be auto, true or false, got %q" $mc) }}
{{- end }}
{{- end }}

{{- define "orv.serviceName" -}}
{{ include "orv.fullname" . }}
{{- end }}

{{- define "orv.servingCertName" -}}
{{ include "orv.fullname" . }}-serving-cert
{{- end }}
