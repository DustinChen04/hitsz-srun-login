package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/PuerkitoBio/goquery"
)

const srunServiceURL = "http://10.248.98.2/srun_portal_sso"

type authOptions struct {
	MFAMethod      string
	MFACode        string
	OTPSecret      string
	RememberMe     bool
	SkipTmpReAuth  bool
	NonInteractive bool
	Stdin          io.Reader
	Stdout         io.Writer
}

func authenticate(service, username, password string, client *http.Client, opts authOptions) (string, error) {
	callbackURL, reused, err := tryExistingSession(service, client)
	if err != nil {
		return "", err
	}
	if reused {
		return callbackURL, nil
	}
	return authenticateWithCredentials(service, username, password, client, opts)
}

func tryExistingSession(service string, client *http.Client) (string, bool, error) {
	prevCheckRedirect := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if strings.HasPrefix(req.URL.String(), service) || isMFAURL(req.URL.String()) {
			return http.ErrUseLastResponse
		}
		return nil
	}
	defer func() { client.CheckRedirect = prevCheckRedirect }()

	loginURL := "https://ids.hit.edu.cn/authserver/login?service=" + url.QueryEscape(service)
	resp, err := client.Get(loginURL)
	if err != nil {
		return "", false, fmt.Errorf("GET login: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusFound {
		callbackURL, err := resp.Location()
		if err != nil {
			return "", false, fmt.Errorf("GET location not found")
		}
		callbackURLStr := callbackURL.String()
		if strings.HasPrefix(callbackURLStr, service) {
			return callbackURLStr, true, nil
		}
		return "", false, fmt.Errorf("unexpected redirect target: %s", callbackURLStr)
	}
	if resp.StatusCode != http.StatusOK {
		return "", false, fmt.Errorf("unexpected login page status: %s", resp.Status)
	}
	return "", false, nil
}

func authenticateWithCredentials(service, username, password string, client *http.Client, opts authOptions) (string, error) {
	client = authLoginClient(service, client)

	loginURL := idsHost + "/authserver/login?service=" + url.QueryEscape(service)
	resp, err := client.Get(loginURL)
	if err != nil {
		return "", fmt.Errorf("GET login: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected login page status: %s", resp.Status)
	}

	doc, err := goquery.NewDocumentFromReader(resp.Body)
	if err != nil {
		return "", fmt.Errorf("parse document: %w", err)
	}

	formData := make(map[string]string)
	formData["username"] = username
	formData["password"] = password

	var pwdSalt string
	doc.Find("form#pwdFromId input[type='hidden']").Each(func(_ int, sel *goquery.Selection) {
		name, _ := sel.Attr("name")
		val, _ := sel.Attr("value")

		if name != "" && val != "" {
			formData[name] = val
			if name == "pwdEncryptSalt" {
				pwdSalt = val
			}
			return
		}
		if id, ok := sel.Attr("id"); ok && id == "pwdEncryptSalt" {
			if v, ok := sel.Attr("value"); ok {
				pwdSalt = v
			}
		}
	})

	if pwdSalt == "" {
		return "", errors.New("fail to get pwdEncryptSalt")
	}
	encPwd, err := aesEncryptPassword(password, pwdSalt)
	if err != nil {
		return "", fmt.Errorf("fail to encrypt password: %w", err)
	}
	formData["password"] = encPwd
	formData["captcha"] = ""
	formData["rememberMe"] = strconv.FormatBool(opts.RememberMe)

	values := url.Values{}
	for k, v := range formData {
		values.Set(k, v)
	}

	postResp, err := client.PostForm(loginURL, values)
	if err != nil {
		return "", fmt.Errorf("POST login: %w", err)
	}
	return completeAuthLogin(client, service, username, postResp, opts)
}

func authLoginClient(service string, client *http.Client) *http.Client {
	loginClient := *client
	loginClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if strings.HasPrefix(req.URL.String(), service) || isMFAURL(req.URL.String()) {
			return http.ErrUseLastResponse
		}
		if client.CheckRedirect != nil {
			return client.CheckRedirect(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &loginClient
}

func completeAuthLogin(client *http.Client, service, username string, resp *http.Response, opts authOptions) (string, error) {
	defer resp.Body.Close()
	responseURL := resp.Request.URL.String()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		location, err := resp.Location()
		if err != nil {
			return "", errors.New("login response is missing a redirect location")
		}
		responseURL = location.String()
		if strings.HasPrefix(responseURL, service) {
			return responseURL, nil
		}
		if !isMFAURL(responseURL) {
			return "", fmt.Errorf("unexpected login redirect to %s", location.Path)
		}
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("read login response: %w", err)
	}
	pageBody := string(body)
	if isMFAPage(responseURL, pageBody) {
		return completeMFA(client, mfaContext{Service: service}, username, pageBody, opts)
	}
	pageURL := resp.Request.URL
	if pageURL.Scheme+"://"+pageURL.Host == idsHost && pageURL.Path == nationalBindAccountPath &&
		strings.Contains(pageBody, "暂未绑定统一身份认证账号") {
		return "", errors.New("national identity login requires a linked HIT account. Open ids.hit.edu.cn and go to 个人中心 → 账号安全 → 国家网证")
	}
	return "", fmt.Errorf("authentication did not return a service ticket (status %s)", resp.Status)
}

func parseTicket(service, urlStr string) (string, error) {
	service += "?ticket="
	if !strings.HasPrefix(urlStr, service) {
		return "", errors.New("invalid ticket url")
	}
	return strings.TrimPrefix(urlStr, service), nil
}
