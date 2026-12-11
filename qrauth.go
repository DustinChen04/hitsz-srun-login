package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/PuerkitoBio/goquery"
)

const nationalBindAccountPath = "/authserver/nationalAuth/redirectBindAccountUrl"

type idsLoginMethod int

const (
	idsLoginPassword idsLoginMethod = iota
	idsLoginQRCode
	idsLoginCTDID
)

type qrLoginState int

const (
	qrWaiting qrLoginState = iota
	qrScanned
	qrConfirmed
	qrExpired
)

func authenticateWithQRCode(service, username string, client *http.Client, opts authOptions, method idsLoginMethod) (string, error) {
	client = authLoginClient(service, client)
	loginURL := idsHost + "/authserver/login?service=" + url.QueryEscape(service)
	page, err := getIDSQRCode(context.Background(), client, "", loginURL, false)
	if err != nil {
		return "", fmt.Errorf("load QR login page: %w", err)
	}
	stdout := opts.Stdout
	if stdout == nil {
		stdout = io.Discard
	}

	var resp *http.Response
	switch method {
	case idsLoginQRCode:
		resp, err = loginWithHITAppQRCode(client, loginURL, service, page, stdout)
	case idsLoginCTDID:
		resp, err = loginWithCyberIdentifyQRCode(client, loginURL, service, stdout)
	default:
		return "", errors.New("unsupported QR login method")
	}
	if err != nil {
		return "", err
	}
	return completeAuthLogin(client, service, username, resp, opts)
}

func loginWithHITAppQRCode(client *http.Client, loginURL, service string, page []byte, stdout io.Writer) (*http.Response, error) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(page)))
	if err != nil {
		return nil, fmt.Errorf("parse QR login page: %w", err)
	}
	form := url.Values{}
	doc.Find("form#qrLoginForm input[type='hidden'][name]").Each(func(_ int, sel *goquery.Selection) {
		form.Set(sel.AttrOr("name", ""), sel.AttrOr("value", ""))
	})
	if form.Get("execution") == "" {
		return nil, errors.New("HIT app QR login form not found")
	}

	const base = idsHost + "/authserver/qrCode"
	token, err := getIDSQRCode(context.Background(), client, loginURL, base+"/getToken?"+qrTimestamp(), true)
	if err != nil {
		return nil, fmt.Errorf("get HIT app QR code token: %w", err)
	}
	uuid := strings.TrimSpace(string(token))
	if uuid == "" {
		return nil, errors.New("HIT app QR code token is empty")
	}
	query := "uuid=" + url.QueryEscape(uuid)
	if err := showIDSQRCode(client, loginURL, base+"/getCode?"+query, "the HIT app", stdout); err != nil {
		return nil, err
	}
	err = pollIDSQRCode(stdout, time.Second, func(ctx context.Context) (qrLoginState, error) {
		body, err := getIDSQRCode(ctx, client, loginURL, base+"/getStatus.htl?"+qrTimestamp()+"&"+query, true)
		if err != nil {
			return qrWaiting, err
		}
		switch strings.TrimSpace(string(body)) {
		case "0":
			return qrWaiting, nil
		case "1":
			return qrConfirmed, nil
		case "2":
			return qrScanned, nil
		case "3":
			return qrExpired, nil
		default:
			return qrWaiting, errors.New("unexpected HIT app QR login status")
		}
	})
	if err != nil {
		return nil, err
	}

	form.Set("uuid", uuid)
	submitURL := idsHost + "/authserver/login?display=qrLogin&service=" + url.QueryEscape(service)
	req, err := http.NewRequest(http.MethodPost, submitURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", idsHost)
	req.Header.Set("Referer", loginURL)
	return client.Do(req)
}

func loginWithCyberIdentifyQRCode(client *http.Client, loginURL, service string, stdout io.Writer) (*http.Response, error) {
	const base = idsHost + "/authserver/nationalAuth"
	body, err := getIDSQRCode(context.Background(), client, loginURL, base+"/nationalAuthQrCode?"+qrTimestamp(), true)
	if err != nil {
		return nil, fmt.Errorf("get national identity QR code sequence: %w", err)
	}
	var challenge struct {
		BizSeq string `json:"bizSeq"`
	}
	if err := json.Unmarshal(body, &challenge); err != nil {
		return nil, fmt.Errorf("decode national identity QR code sequence: %w", err)
	}
	if challenge.BizSeq == "" {
		return nil, errors.New("national identity QR code sequence is empty")
	}

	query := "bizSeq=" + url.QueryEscape(challenge.BizSeq)
	if err := showIDSQRCode(client, loginURL, base+"/getCode?"+qrTimestamp()+"&"+query, "the National Network Identity Authentication app", stdout); err != nil {
		return nil, err
	}
	err = pollIDSQRCode(stdout, 2500*time.Millisecond, func(ctx context.Context) (qrLoginState, error) {
		body, err := getIDSQRCode(ctx, client, loginURL, base+"/getAuthStatus?"+qrTimestamp()+"&"+query, true)
		if err != nil {
			return qrWaiting, err
		}
		var status struct {
			State any `json:"state"`
		}
		if err := json.Unmarshal(body, &status); err != nil {
			return qrWaiting, err
		}
		switch status.State {
		case "0", float64(0):
			return qrConfirmed, nil
		case "1", float64(1):
			return qrExpired, nil
		case nil, "":
			return qrWaiting, nil
		default:
			return qrWaiting, fmt.Errorf("national identity authentication failed (state %v)", status.State)
		}
	})
	if err != nil {
		return nil, err
	}

	submitURL := idsHost + nationalBindAccountPath + "?" + qrTimestamp() + "&" + query + "&combinedSuccessUrl=" + url.QueryEscape(service)
	req, err := http.NewRequest(http.MethodGet, submitURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Referer", loginURL)
	return client.Do(req)
}

func qrTimestamp() string {
	return "ts=" + strconv.FormatInt(time.Now().UnixMilli(), 10)
}

func getIDSQRCode(ctx context.Context, client *http.Client, referer, endpoint string, ajax bool) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if referer != "" {
		req.Header.Set("Referer", referer)
	}
	if ajax {
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
	}
	resp, err := client.Do(req)
	if err != nil {
		var requestErr *url.Error
		if errors.As(err, &requestErr) {
			return nil, requestErr.Err
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %s", resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

func showIDSQRCode(client *http.Client, loginURL, imageURL, app string, stdout io.Writer) error {
	image, err := getIDSQRCode(context.Background(), client, loginURL, imageURL, false)
	if err != nil {
		return fmt.Errorf("download login QR code: %w", err)
	}
	path, err := printLoginQRCode(stdout, image)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "Scan with %s. QR code saved to %s\nWaiting for scan...\n", app, path)
	return err
}

func pollIDSQRCode(stdout io.Writer, interval time.Duration, status func(context.Context) (qrLoginState, error)) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var scanned bool
	for {
		select {
		case <-ctx.Done():
			return errors.New("timed out waiting for QR login")
		case <-ticker.C:
			state, err := status(ctx)
			if err != nil {
				return fmt.Errorf("check QR login status: %w", err)
			}
			switch state {
			case qrWaiting:
				if scanned {
					return errors.New("QR login canceled or scan no longer active")
				}
			case qrConfirmed:
				return nil
			case qrExpired:
				return errors.New("login QR code expired; run the command again to get a new one")
			case qrScanned:
				if !scanned {
					fmt.Fprintln(stdout, "QR code scanned. Confirm login on your phone.")
					scanned = true
				}
			}
		}
	}
}
