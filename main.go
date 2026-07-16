package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

type Config struct {
	Sites            []string `mapstructure:"sites"`
	TimeoutSeconds   int      `mapstructure:"timeout_seconds"`
	WarnDays         int      `mapstructure:"warn_days"`
	FeishuWebhookURL string   `mapstructure:"feishu_webhook_url"`
}

type certWarning struct {
	Site     string
	DaysLeft int
	NotAfter time.Time
}

var (
	cfgFile string
	cfg     Config
	noColor bool
)

var rootCmd = &cobra.Command{
	Use:   "certcheck",
	Short: "Check HTTPS certificate validity",
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := viper.Unmarshal(&cfg); err != nil {
			return err
		}

		if len(cfg.Sites) == 0 {
			return errors.New("no sites configured; set sites in config file")
		}

		if cfg.TimeoutSeconds <= 0 {
			cfg.TimeoutSeconds = 5
		}

		now := time.Now()
		invalidCount := 0
		var warnings []certWarning

		for _, raw := range cfg.Sites {
			site := strings.TrimSpace(raw)
			if site == "" {
				continue
			}

			addr, host, display := normalizeSite(site)
			cert, err := fetchCert(addr, host, cfg.TimeoutSeconds)
			if err != nil {
				fmt.Printf("%s: error: %v\n", display, err)
				invalidCount++
				continue
			}

			validNow := now.After(cert.NotBefore) && now.Before(cert.NotAfter)
			daysLeft := int(cert.NotAfter.Sub(now).Hours() / 24)

			status := "valid"
			if !validNow {
				status = "invalid"
				invalidCount++
			} else if cfg.WarnDays > 0 && daysLeft <= cfg.WarnDays {
				status = "warning"
				warnings = append(warnings, certWarning{
					Site:     display,
					DaysLeft: daysLeft,
					NotAfter: cert.NotAfter,
				})
			}

			coloredStatus := colorizeStatus(status)

			fmt.Printf("%s\n", display)
			fmt.Printf("  Subject:   %s\n", cert.Subject.String())
			fmt.Printf("  Issuer:    %s\n", cert.Issuer.String())
			fmt.Printf("  NotBefore: %s\n", cert.NotBefore.Format(time.RFC3339))
			fmt.Printf("  NotAfter:  %s\n", cert.NotAfter.Format(time.RFC3339))
			fmt.Printf("  DaysLeft:  %d\n", daysLeft)
			fmt.Printf("  Status:    %s\n", coloredStatus)
		}

		var runErr error
		if err := sendFeishuWarnings(cfg.FeishuWebhookURL, warnings, cfg.TimeoutSeconds); err != nil {
			runErr = fmt.Errorf("send Feishu warning: %w", err)
		}

		if invalidCount > 0 {
			runErr = errors.Join(runErr, fmt.Errorf("%d site(s) have invalid certificates", invalidCount))
		}

		return runErr
	},
}

func init() {
	cobra.OnInitialize(initConfig)
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file (default is ./config.yaml or $HOME/.certcheck/config.yaml)")
	rootCmd.PersistentFlags().BoolVar(&noColor, "no-color", false, "disable colored status output")
}

func initConfig() {
	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
	} else {
		viper.SetConfigName("config")
		viper.SetConfigType("yaml")
		viper.AddConfigPath(".")
		viper.AddConfigPath("$HOME/.certcheck")
	}

	viper.SetDefault("timeout_seconds", 5)
	viper.SetDefault("warn_days", 0)
	viper.SetDefault("sites", []string{})
	viper.SetDefault("feishu_webhook_url", "")

	if err := viper.ReadInConfig(); err != nil {
		var notFound viper.ConfigFileNotFoundError
		if cfgFile != "" || !errors.As(err, &notFound) {
			fmt.Fprintf(os.Stderr, "failed to read config: %v\n", err)
			os.Exit(1)
		}
	}
}

func normalizeSite(site string) (addr string, host string, display string) {
	input := site
	if !strings.HasPrefix(strings.ToLower(site), "https://") {
		site = "https://" + site
	}

	u, err := url.Parse(site)
	if err != nil {
		return site, "", input
	}

	host = u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}

	addr = net.JoinHostPort(host, port)
	display = u.String()
	return addr, host, display
}

func fetchCert(addr string, serverName string, timeoutSeconds int) (*x509.Certificate, error) {
	if serverName == "" {
		return nil, errors.New("missing host name")
	}

	dialer := net.Dialer{Timeout: time.Duration(timeoutSeconds) * time.Second}
	conn, err := tls.DialWithDialer(&dialer, "tcp", addr, &tls.Config{ServerName: serverName})
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, errors.New("no peer certificates")
	}

	return state.PeerCertificates[0], nil
}

func colorizeStatus(status string) string {
	if noColor {
		return status
	}

	const (
		colorReset  = "\033[0m"
		colorRed    = "\033[31m"
		colorYellow = "\033[33m"
		colorGreen  = "\033[32m"
	)

	switch status {
	case "invalid":
		return colorRed + status + colorReset
	case "warning":
		return colorYellow + status + colorReset
	default:
		return colorGreen + status + colorReset
	}
}

func sendFeishuWarnings(webhookURL string, warnings []certWarning, timeoutSeconds int) error {
	webhookURL = strings.TrimSpace(webhookURL)
	if webhookURL == "" || len(warnings) == 0 {
		return nil
	}

	var message strings.Builder
	fmt.Fprintf(&message, "证书到期预警（%d）", len(warnings))
	for _, warning := range warnings {
		fmt.Fprintf(
			&message,
			"\n- %s：剩余 %d 天，到期时间 %s",
			warning.Site,
			warning.DaysLeft,
			warning.NotAfter.Format(time.RFC3339),
		)
	}

	payload, err := json.Marshal(map[string]any{
		"msg_type": "text",
		"content": map[string]string{
			"text": message.String(),
		},
	})
	if err != nil {
		return fmt.Errorf("marshal request: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost, webhookURL, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: time.Duration(timeoutSeconds) * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("unexpected HTTP status %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}

	var result struct {
		Code          *int   `json:"code"`
		StatusCode    *int   `json:"StatusCode"`
		Msg           string `json:"msg"`
		StatusMessage string `json:"StatusMessage"`
	}
	if len(body) > 0 && json.Unmarshal(body, &result) == nil {
		if result.Code != nil && *result.Code != 0 {
			return fmt.Errorf("Feishu returned code %d: %s", *result.Code, result.Msg)
		}
		if result.StatusCode != nil && *result.StatusCode != 0 {
			return fmt.Errorf("Feishu returned status code %d: %s", *result.StatusCode, result.StatusMessage)
		}
	}

	return nil
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}
