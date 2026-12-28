package managed

import "testing"

func TestOf(t *testing.T) {
	l := func(managed, mode string) map[string]string {
		m := map[string]string{"app": "x"}
		if managed != "" {
			m[Label] = managed
		}
		if mode != "" {
			m[ModeLabel] = mode
		}
		return m
	}
	for _, tc := range []struct {
		name           string
		namespace, pod map[string]string
		want           Wish
	}{
		{"nothing", nil, nil, Wish{}},
		{"other labels", l("", ""), l("", ""), Wish{}},
		{"namespace", l("true", ""), nil, Wish{Managed: true}},
		{"pod", nil, l("true", ""), Wish{Managed: true}},
		{"namespace, strict", l("true", "restrictive"), l("", ""), Wish{true, true}},
		{"pod, strict", nil, l("true", "restrictive"), Wish{true, true}},
		{"one strict pod in a namespace", l("true", "permissive"), l("", "restrictive"), Wish{true, true}},
		{"a pod cannot leave", l("true", ""), l("false", ""), Wish{Managed: true}},
		{"a pod cannot loosen", l("true", "restrictive"), l("true", "permissive"), Wish{true, true}},
		{"a pod may join a namespace that is out", l("false", ""), l("true", ""), Wish{Managed: true}},
		{"strict alone does nothing", l("", "restrictive"), l("", "restrictive"), Wish{}},
		{"other values do nothing", l("yes", "strict"), l("1", "Restrictive"), Wish{}},
	} {
		if got := Of(tc.namespace, tc.pod); got != tc.want {
			t.Errorf("%s: %+v", tc.name, got)
		}
	}
}
