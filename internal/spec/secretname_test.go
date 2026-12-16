package spec

import (
	"slices"
	"testing"
)

func TestLooksSecret(t *testing.T) {
	for name, want := range map[string]bool{
		"DB_PASSWORD": true, "API_TOKEN": true, "AWS_SECRET_ACCESS_KEY": true, "SMTP_PASS": true, "PGPASSWORD": true,
		"SECRET_KEY_BASE": true, "APP_KEY": true, "SESSION_SECRET": true, "GITHUB_TOKEN_2": true, "db_password": true, "STRIPE_APIKEY": true,
		"TOKEN_TTL": false, "PASSWORD_MIN_LENGTH": false, "KEYBOARD": false, "PWD": false, "PUBLIC_KEY": false, "SORT_KEY": false, "KEY": false,
		"AWS_ACCESS_KEY_ID": false, "POSTGRES_PASSWORD_FILE": false, "COMPASS": false, "BYPASS": false, "DATABASE": false, "_": false, "": false,
	} {
		if got := LooksSecret(name); got != want {
			t.Errorf("LooksSecret(%q) = %v", name, got)
		}
	}
}

func TestLiteralSecrets(t *testing.T) {
	a, err := Parse([]byte(`name: shop
services:
  web:
    image: nginx:1.27
    env:
      DB_PASSWORD: literal-value
      API_TOKEN: ${secrets.API_TOKEN}
      MAIL_PASS: "prefix-${secrets.MAIL}"
      ALLOW_EMPTY_PASSWORD: "yes"
      ADMIN_PASSWORD: ""
      TOKEN_TTL: 1h
    secrets: [MAIL, API_TOKEN]
jobs:
  nightly:
    service: web
    command: ["true"]
    schedule: "0 3 * * *"
    env:
      SYNC_TOKEN: literal-value
`))
	if err != nil {
		t.Fatal(err)
	}
	want := []LiteralSecret{{"DB_PASSWORD", "web"}, {"MAIL_PASS", "web"}, {"SYNC_TOKEN", "job nightly"}}
	if got := a.LiteralSecrets(); !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}
