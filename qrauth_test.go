package main

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"strings"
	"testing"
)

func TestAuthenticateWithQRCode(t *testing.T) {
	const loginForm = `<form id="qrLoginForm">
		<input type="hidden" name="lt" value=""><input type="hidden" name="uuid" value="">
		<input type="hidden" name="cllt" value="qrLogin"><input type="hidden" name="dllt" value="generalLogin">
		<input type="hidden" name="execution" value="e3s1"><input type="hidden" name="_eventId" value="submit">
		<input type="hidden" name="rmShown" value="1"></form>`
	const callback = srunServiceURL + "?ticket=ST-test"
	const mfaPath = "/authserver/reAuthCheck/reAuthLoginView.do"
	const mfaURL = mfaPath + "?isMultifactor=true"
	qrPNG := testQRCodePNG(t)

	type requestStep struct {
		method, path, body, location string
		query, form                  map[string]string
	}
	loginStep := requestStep{method: "GET", path: "/authserver/login", query: map[string]string{"service": srunServiceURL}, body: loginForm}
	hitAppSetup := []requestStep{
		{method: "GET", path: "/authserver/qrCode/getToken", body: "app-token"},
		{method: "GET", path: "/authserver/qrCode/getCode", query: map[string]string{"uuid": "app-token"}, body: qrPNG},
	}
	nationalSetup := []requestStep{
		{method: "GET", path: "/authserver/nationalAuth/nationalAuthQrCode", body: `{"bizSeq":"test-sequence"}`},
		{method: "GET", path: "/authserver/nationalAuth/getCode", query: map[string]string{"bizSeq": "test-sequence"}, body: qrPNG},
	}
	tests := []struct {
		name             string
		method           idsLoginMethod
		steps            []requestStep
		wantError        string
		wantConfirmation bool
	}{
		{
			name: "HIT app scan and confirmation", method: idsLoginQRCode,
			wantConfirmation: true,
			steps: []requestStep{
				{method: "GET", path: "/authserver/qrCode/getStatus.htl", query: map[string]string{"uuid": "app-token"}, body: "0"},
				{method: "GET", path: "/authserver/qrCode/getStatus.htl", query: map[string]string{"uuid": "app-token"}, body: "2"},
				{method: "GET", path: "/authserver/qrCode/getStatus.htl", query: map[string]string{"uuid": "app-token"}, body: "1"},
				{method: "POST", path: "/authserver/login", location: callback,
					query: map[string]string{"display": "qrLogin", "service": srunServiceURL},
					form:  map[string]string{"lt": "", "uuid": "app-token", "cllt": "qrLogin", "dllt": "generalLogin", "execution": "e3s1", "_eventId": "submit", "rmShown": "1"}},
			},
		},
		{
			name: "national identity with OTP", method: idsLoginCTDID,
			steps: []requestStep{
				{method: "GET", path: "/authserver/nationalAuth/getAuthStatus", query: map[string]string{"bizSeq": "test-sequence"}, body: `{"code":"0","state":null,"message":"SUCCESS"}`},
				{method: "GET", path: "/authserver/nationalAuth/getAuthStatus", query: map[string]string{"bizSeq": "test-sequence"}, body: `{"state":"0"}`},
				{method: "GET", path: "/authserver/nationalAuth/redirectBindAccountUrl", query: map[string]string{"bizSeq": "test-sequence", "combinedSuccessUrl": srunServiceURL}, location: mfaURL},
				{method: "GET", path: mfaPath, query: map[string]string{"isMultifactor": "true", "service": srunServiceURL}, body: `<div class="reauth-tab-item" data-type="10"></div>`},
				{method: "POST", path: "/authserver/reAuthCheck/changeReAuthType.do", form: map[string]string{"service": srunServiceURL, "isMultifactor": "true", "reAuthType": "10"}},
				{method: "POST", path: "/authserver/reAuthCheck/reAuthSubmit.do", form: map[string]string{"service": srunServiceURL, "isMultifactor": "true", "reAuthType": "10", "otpCode": "123456", "password": ""}, body: `{"code":"reauth_success"}`},
				{method: "GET", path: "/authserver/login", query: map[string]string{"service": srunServiceURL}, location: callback},
			},
		},
		{
			name: "HIT app QR code expired", method: idsLoginQRCode,
			wantError: "expired",
			steps: []requestStep{
				{method: "GET", path: "/authserver/qrCode/getStatus.htl", body: "3"},
			},
		},
		{
			name: "HIT app confirmation canceled", method: idsLoginQRCode,
			wantError: "canceled", wantConfirmation: true,
			steps: []requestStep{
				{method: "GET", path: "/authserver/qrCode/getStatus.htl", body: "2"},
				{method: "GET", path: "/authserver/qrCode/getStatus.htl", body: "0"},
			},
		},
		{
			name: "HIT app returned an unexpected status", method: idsLoginQRCode,
			wantError: "unexpected HIT app QR login status",
			steps: []requestStep{
				{method: "GET", path: "/authserver/qrCode/getStatus.htl", body: "4"},
			},
		},
		{
			name: "national identity QR code expired", method: idsLoginCTDID,
			wantError: "expired",
			steps: []requestStep{
				{method: "GET", path: "/authserver/nationalAuth/getAuthStatus", body: `{"state":"1"}`},
			},
		},
		{
			name: "national identity authentication failed", method: idsLoginCTDID,
			wantError: "national identity authentication failed",
			steps: []requestStep{
				{method: "GET", path: "/authserver/nationalAuth/getAuthStatus", body: `{"state":"3"}`},
			},
		},
		{
			name: "national identity is not linked to HIT SSO", method: idsLoginCTDID,
			wantError: "国家网证",
			steps: []requestStep{
				{method: "GET", path: "/authserver/nationalAuth/getAuthStatus", query: map[string]string{"bizSeq": "test-sequence"}, body: `{"state":"0"}`},
				{method: "GET", path: "/authserver/nationalAuth/redirectBindAccountUrl", query: map[string]string{"bizSeq": "test-sequence", "combinedSuccessUrl": srunServiceURL}, body: `<html><body><p>该网络身份应用标识暂未绑定统一身份认证账号</p></body></html>`},
			},
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			steps := []requestStep{loginStep}
			if tt.method == idsLoginQRCode {
				steps = append(steps, hitAppSetup...)
			} else {
				steps = append(steps, nationalSetup...)
			}
			steps = append(steps, tt.steps...)
			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatal(err)
			}
			next := 0
			client := &http.Client{Jar: jar, Transport: mfaDeviceRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				next++
				if next > len(steps) {
					return nil, fmt.Errorf("unexpected request: %s %s", req.Method, req.URL)
				}
				step := steps[next-1]
				if req.Method != step.method || req.URL.Path != step.path {
					t.Fatalf("request %d = %s %s, want %s %s", next, req.Method, req.URL.Path, step.method, step.path)
				}
				for key, value := range step.query {
					if got := req.URL.Query().Get(key); got != value {
						t.Errorf("request %d query %s = %q, want %q", next, key, got, value)
					}
				}
				if err := req.ParseForm(); err != nil {
					t.Fatal(err)
				}
				for key, value := range step.form {
					if got := req.PostForm.Get(key); got != value || !req.PostForm.Has(key) {
						t.Errorf("request %d form %s = %q, want %q", next, key, got, value)
					}
				}
				resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Request: req, Body: io.NopCloser(strings.NewReader(step.body))}
				if next == 1 {
					resp.Header.Set("Set-Cookie", "JSESSIONID=test-session; Path=/authserver; Secure")
				} else if cookie, err := req.Cookie("JSESSIONID"); err != nil || cookie.Value != "test-session" {
					t.Errorf("request %d is missing the login session cookie", next)
				}
				if step.location != "" {
					resp.StatusCode = http.StatusFound
					resp.Header.Set("Location", step.location)
				}
				return resp, nil
			})}

			var output bytes.Buffer
			opts := authOptions{MFAMethod: "otp", MFACode: "123456", NonInteractive: true, Stdout: &output}
			got, err := authenticateWithQRCode(srunServiceURL, "", client, opts, tt.method)
			if _, after, found := strings.Cut(output.String(), "QR code saved to "); found {
				path, _, _ := strings.Cut(after, "\n")
				t.Cleanup(func() { os.Remove(path) })
				if data, err := os.ReadFile(path); err != nil || string(data) != qrPNG {
					t.Errorf("temporary file does not contain the original PNG: %v", err)
				}
			} else {
				t.Error("output does not identify the saved QR code")
			}
			if tt.wantError != "" {
				if got != "" || err == nil || !strings.Contains(err.Error(), tt.wantError) {
					t.Fatalf("authenticateWithQRCode() = %q, %v, want no callback and an error containing %q", got, err, tt.wantError)
				}
			} else if err != nil || got != callback {
				t.Fatalf("authenticateWithQRCode() = %q, %v, want %q", got, err, callback)
			}
			if next != len(steps) {
				t.Errorf("sent %d requests, want %d", next, len(steps))
			}
			if !strings.Contains(output.String(), "█") {
				t.Error("output does not contain a terminal QR code")
			}
			if tt.wantConfirmation && !strings.Contains(output.String(), "Confirm login on your phone") {
				t.Error("output does not ask for confirmation after scan")
			}
		})
	}
}

func testQRCodePNG(t *testing.T) string {
	t.Helper()
	const size, border = 21, 4
	img := image.NewGray(image.Rect(0, 0, size+2*border, size+2*border))
	draw.Draw(img, img.Bounds(), image.White, image.Point{}, draw.Src)
	for _, corner := range []image.Point{{X: border, Y: border}, {X: border + size - 7, Y: border}, {X: border, Y: border + size - 7}} {
		for _, layer := range []struct {
			inset int
			fill  image.Image
		}{{0, image.Black}, {1, image.White}, {2, image.Black}} {
			rect := image.Rectangle{Min: corner, Max: corner.Add(image.Pt(7, 7))}.Inset(layer.inset)
			draw.Draw(img, rect, layer.fill, image.Point{}, draw.Src)
		}
	}
	for i := 8; i < size-8; i += 2 {
		img.SetGray(border+i, border+6, color.Gray{Y: 0})
		img.SetGray(border+6, border+i, color.Gray{Y: 0})
	}
	var data bytes.Buffer
	if err := png.Encode(&data, img); err != nil {
		t.Fatal(err)
	}
	return data.String()
}
