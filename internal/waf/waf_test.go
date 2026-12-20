package waf

import (
	"context"
	"reflect"
	"testing"

	"ctz/internal/config"
	"ctz/internal/execx"
	"ctz/internal/model"
)

func TestParseAndDetect(t *testing.T) {
	out := "banner text\n[{\"url\":\"https://x\",\"detected\":true,\"firewall\":\"Cloudfront\",\"manufacturer\":\"Amazon\"}]"
	payload, err := ParseJSON(out)
	if err != nil {
		t.Fatal(err)
	}
	detected, products := Detection(payload)
	if !detected || !reflect.DeepEqual(products, []string{"Cloudfront (Amazon)"}) {
		t.Errorf("detected=%v products=%v", detected, products)
	}
}

func TestNoDetectionAndGeneric(t *testing.T) {
	payload, _ := ParseJSON(`[{"detected":false,"firewall":"None","manufacturer":"None"}]`)
	if d, p := Detection(payload); d || len(p) != 0 {
		t.Errorf("d=%v p=%v", d, p)
	}
	payload, _ = ParseJSON(`[{"detected":true,"firewall":"Generic"}]`)
	if d, p := Detection(payload); !d || len(p) != 0 {
		t.Errorf("generic should detect with no product: d=%v p=%v", d, p)
	}
	if _, err := ParseJSON("   "); err == nil {
		t.Error("empty output should error")
	}
	if _, err := ParseJSON("no json here"); err == nil {
		t.Error("non-json should error")
	}
}

func TestGenericDetectionNamesNoProduct(t *testing.T) {
	run := func(context.Context, string, ...string) (execx.Result, error) {
		return execx.Result{Stdout: `[{"url":"http://x","detected":true,"trigger_url":"http://x/?a","firewall":"Generic","manufacturer":"Unknown"}]`}, nil
	}
	res := Scan(context.Background(), run, &config.Config{WAF: true}, "x.example.com", []int{80})
	if !res.Checked || !res.Detected || !reflect.DeepEqual(res.Products, []string{Unknown}) {
		t.Errorf("generic detection = %+v", res)
	}
}

func TestNamed(t *testing.T) {
	nginx := "nginx/1.10.3 (Ubuntu)"
	for _, c := range []struct {
		products, want []string
	}{
		{[]string{Unknown}, nil},
		{[]string{nginx}, nil}, // saved by an earlier version
		{[]string{"Cloudflare", nginx, Unknown}, []string{"Cloudflare"}},
	} {
		r := model.TargetResult{WebServer: &nginx, WAF: model.WAFResult{Checked: true, Detected: true, Products: c.products}}
		if got := Named(r); !reflect.DeepEqual(got, c.want) {
			t.Errorf("Named(%v) = %v, want %v", c.products, got, c.want)
		}
	}
}
