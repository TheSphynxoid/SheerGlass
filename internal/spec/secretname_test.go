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
	want := []LiteralSecret{{Name: "DB_PASSWORD", Where: "web"}, {Name: "MAIL_PASS", Where: "web"}, {Name: "SYNC_TOKEN", Where: "job nightly"}}
	if got := a.LiteralSecrets(); !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// What is warned of and what isn't, for names and values as they are commonly
// written. A warning that comes too often is read by nobody.
func TestLiteralSecretLine(t *testing.T) {
	const drawn = "sk_live_51HxT2eZvKYlo2C" // made up
	for _, c := range []struct {
		name, value string
		want        string // "", "value" or "url"
	}{
		{"STRIPE_KEY", drawn, "value"}, {"SENDGRID_KEY", "SG.x1y2z3x1y2z3x1y2", "value"}, {"S3_KEY", "", ""},
		{"STRIPE_KEY", "test", ""}, {"LICENSE_KEY", "community-edition", ""}, {"SSH_KEY", "/run/keys/id_ed25519", ""},
		{"PUBLIC_KEY", drawn, ""}, {"STRIPE_PUBLISHABLE_KEY", drawn, ""}, {"RECAPTCHA_SITE_KEY", drawn, ""},
		{"SORT_KEY", "created_at_2026_desc", ""}, {"CACHE_KEY", "sessions-v2-eu-west-1", ""}, {"S3_OBJECT_KEY", "backups/2026/latest.tar", ""},
		{"KEYCLOAK_URL", "https://id.example.net/realms/main2", ""}, {"S3_KEY_PREFIX", "uploads/2026/production", ""}, {"KEY_ID", drawn, ""},
		{"API_KEY", "short", "value"}, {"API_KEY", "${secrets.API_KEY}", ""},

		{"DB_PASSWORD", "${hunter-marker}", "value"}, {"DB_PASSWORD", "${DB_PASSWORD}", "value"}, {"DB_PASSWORD", "${secrets.DB} ", ""},
		{"DB_PASSWORD", "${secrets.DB}x", "value"}, {"DB_PASSWORD", "${resources.db.password}", ""},
		{"DB_PASSWORD", "/run/secrets/db", ""}, {"SMTP_PASS", "no", ""},

		{"DATABASE_URL", "postgres://app:password@db/app", "url"}, {"DATABASE_URL", "postgres://app:${hunter-marker}@db/app", "url"},
		{"DATABASE_URL", "postgres://app:${secrets.DB}@db/app", ""}, {"DATABASE_URL", "${resources.db.url}", ""},
		{"DATABASE_URL", "postgres://app@db/app", ""}, {"DATABASE_URL", "postgres://app:@db/app", ""}, {"DATABASE_URL", "postgres://db:5432/app?x=a@b", ""},
		{"REDIS", "redis://:pw@cache:6379/0", "url"}, {"BROKERS", "amqp://mq1:5672,amqp://a:b@mq2:5672", "url"},
		{"DSN", "app:password@tcp(db:3306)/app", "url"}, {"DSN", "app:p@ss:w0rd@tcp(db:3306)/app?parseTime=true", "url"}, {"DSN", "app:pw@unix(/run/mysqld.sock)/app", "url"},
		{"DSN", "app:${secrets.DB}@tcp(db:3306)/app", ""}, {"DSN", "app@tcp(db:3306)/app", ""}, {"DSN", "tcp(db:3306)/app", ""}, {"CONTACT", "mail:ops@example.net (tcp)", ""},
		{"CONN", "Server=db;User=sa;Password=hunter2", "url"}, {"CONN", "Data Source=db; Pwd = 'a b';Encrypt=no", "url"}, {"CONN", "host=db user=app password=hunter2 sslmode=disable", "url"},
		{"CONN", "Server=db;User=sa;Password=${secrets.DB}", ""}, {"CONN", "Server=db;User=sa;Password=${hunter-marker}", "url"}, {"CONN", "Server=db;Integrated Security=true", ""},
		{"CONN", "Server=db;Password=;User=sa", ""}, {"CONN", "Server={host};User={user};Password={password}", ""}, {"LOG_FORMAT", "user=%u password=%p host=%h", ""},
		{"HINT", "set password=... in the file", ""}, {"FLAGS", "--host=db --password-file=/run/pw", ""}, {"RULES", "host=required;password_min_length=12", ""},
		{"JDBC", "jdbc:sqlserver://db:1433;databaseName=app;user=sa;password=hunter2;encrypt=true", "url"}, {"JDBC", "jdbc:postgresql://db/app?user=a&password=hunter2", "url"},
		{"JDBC", "jdbc:postgresql://db/app?password=hunter2&user=a&ssl=true", "url"}, {"JDBC", "jdbc:postgresql://db/app?user=a&password=${hunter-marker}", "url"},
		{"JDBC", "jdbc:postgresql://db/app?user=a&password=${secrets.DB}", ""}, {"JDBC", "jdbc:sqlserver://db;user=sa;password={password}", ""},
		{"JDBC", "jdbc:postgresql://db/app?user=a&password=&ssl=true", ""}, {"JDBC", "jdbc:postgresql://db/app?user=a", ""}, {"JDBC", "jdbc:sqlserver://db;integratedSecurity=true", ""},
		{"HELP_URL", "https://example.net/reset?password=forgotten", ""}, {"HELP_URL", "https://example.net/login?user=me&password_min_length=12", ""},
		{"LOGIN_URL", "https://example.net/login?user=%u&password=%p", ""}, {"NEXT", "/login?user=a&password=b", ""},
		{"SITE", "https://example.net:8443/@user", ""}, {"MAIL", "smtp://mail.example.net:25?from=a@example.net", ""}, {"PROXY", "http://proxy:3128", ""},
	} {
		a := &App{Services: map[string]Service{"web": {Env: map[string]string{c.name: c.value}}}}
		got := ""
		if l := a.LiteralSecrets(); len(l) == 1 {
			got = map[bool]string{false: "value", true: "url"}[l[0].InAddress]
		}
		if got != c.want {
			t.Errorf("%s: %s: warned of %q, want %q", c.name, c.value, got, c.want)
		}
	}
}
