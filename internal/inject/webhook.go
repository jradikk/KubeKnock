package inject

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const maxReview = 8 << 20 // the API server sends at most 3 MiB per object, and up to two

// Routes adds the admission webhooks: /mutate puts the agent into new pods, and
// /validate has the last word after all other webhooks.
func (t *Template) Routes(m *http.ServeMux) {
	m.HandleFunc("POST /mutate", t.review(func(r *admissionv1.AdmissionRequest, p, _ *corev1.Pod) (*admissionv1.AdmissionResponse, error) {
		if r.Operation != admissionv1.Create || !Wanted(p) {
			return &admissionv1.AdmissionResponse{}, nil
		}
		b, err := t.Patch(p)
		kind := admissionv1.PatchTypeJSONPatch
		return &admissionv1.AdmissionResponse{Patch: b, PatchType: &kind}, err
	}))
	m.HandleFunc("POST /validate", t.review(func(_ *admissionv1.AdmissionRequest, p, old *corev1.Pod) (*admissionv1.AdmissionResponse, error) {
		return &admissionv1.AdmissionResponse{}, t.Check(p, old)
	}))
}

func (t *Template) review(fn func(r *admissionv1.AdmissionRequest, p, old *corev1.Pod) (*admissionv1.AdmissionResponse, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, q *http.Request) {
		var in admissionv1.AdmissionReview
		b, err := io.ReadAll(http.MaxBytesReader(w, q.Body, maxReview))
		if err == nil {
			err = json.Unmarshal(b, &in)
		}
		if err != nil || in.Request == nil {
			http.Error(w, "not an admission review", http.StatusBadRequest)
			return
		}
		r := in.Request
		p, old := &corev1.Pod{}, (*corev1.Pod)(nil)
		if err = json.Unmarshal(r.Object.Raw, p); err == nil && len(r.OldObject.Raw) > 0 {
			old = &corev1.Pod{}
			err = json.Unmarshal(r.OldObject.Raw, old)
		}
		var out *admissionv1.AdmissionResponse
		if err == nil {
			out, err = fn(r, p, old)
		}
		if err != nil {
			slog.Warn("pod refused", "namespace", r.Namespace, "pod", r.Name, "error", err)
			out = &admissionv1.AdmissionResponse{Result: &metav1.Status{Message: err.Error(), Reason: metav1.StatusReasonForbidden, Code: http.StatusForbidden}}
		}
		out.UID, out.Allowed = r.UID, err == nil
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(&admissionv1.AdmissionReview{TypeMeta: in.TypeMeta, Response: out})
	}
}
