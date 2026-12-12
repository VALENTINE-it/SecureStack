package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/securestack/securestack/internal/advisory"
	"github.com/securestack/securestack/internal/auth"
	"github.com/securestack/securestack/internal/config"
	"github.com/securestack/securestack/internal/db"
	"github.com/securestack/securestack/internal/store"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	ctx := context.Background()
	cfg, err := config.Load(config.IsDevModeEnv())
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(1)
	}
	if cfg.UseMemStore || cfg.DatabaseURL == "" {
		fmt.Fprintln(os.Stderr, "config error: admin CLI requires PostgreSQL configuration")
		os.Exit(1)
	}

	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "database error: %v\n", err)
		os.Exit(1)
	}
	defer pool.Close()

	syncPool, err := db.Connect(ctx, cfg.AdvisorySyncDBURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sync database error: %v\n", err)
		os.Exit(1)
	}
	defer syncPool.Close()

	st := store.NewPGStore(pool, syncPool)

	switch os.Args[1] {
	case "reset-password":
		fs := flag.NewFlagSet("reset-password", flag.ExitOnError)
		email := fs.String("email", "", "target user email")
		operator := fs.String("operator", "cli-operator", "operator identifier")
		ttlHours := fs.Int("ttl-hours", 1, "token lifetime in hours (1..24)")
		_ = fs.Parse(os.Args[2:])
		if *email == "" || *ttlHours < 1 || *ttlHours > 24 {
			fmt.Fprintln(os.Stderr, "valid --email and --ttl-hours [1..24] required")
			os.Exit(2)
		}
		u, err := st.GetUserByEmail(ctx, *email)
		if err != nil {
			fmt.Fprintf(os.Stderr, "user lookup failed: %v\n", err)
			os.Exit(1)
		}
		raw, hash, err := auth.GenerateOpaqueToken("ss_rst_")
		if err != nil {
			fmt.Fprintf(os.Stderr, "token error: %v\n", err)
			os.Exit(1)
		}
		exp := time.Now().UTC().Add(time.Duration(*ttlHours) * time.Hour)
		if err := st.CreatePasswordResetToken(ctx, u.ID, hash, *operator, exp); err != nil {
			fmt.Fprintf(os.Stderr, "create reset token failed: %v\n", err)
			os.Exit(1)
		}
		// Printed solely to operator terminal (never structured app logs)
		fmt.Printf("One-time password reset token (expires %s):\n  %s/reset-password/%s\n", exp.Format(time.RFC3339), cfg.FrontendOrigin, raw)

	case "revoke-reset":
		fs := flag.NewFlagSet("revoke-reset", flag.ExitOnError)
		email := fs.String("email", "", "target user email")
		_ = fs.Parse(os.Args[2:])
		u, err := st.GetUserByEmail(ctx, *email)
		if err != nil {
			fmt.Fprintf(os.Stderr, "user lookup failed: %v\n", err)
			os.Exit(1)
		}
		if err := st.RevokePasswordResetTokensForUser(ctx, u.ID); err != nil {
			fmt.Fprintf(os.Stderr, "revoke failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("Active password reset tokens revoked.")

	case "osv-import":
		fs := flag.NewFlagSet("osv-import", flag.ExitOnError)
		bundle := fs.String("bundle", "", "path to offline OSV JSON bundle")
		sha := fs.String("sha256", "", "expected bundle SHA-256 hex digest")
		force := fs.Bool("force", false, "bypass >50% count drop sanity gate")
		_ = fs.Parse(os.Args[2:])
		if *bundle == "" {
			fmt.Fprintln(os.Stderr, "--bundle is required")
			os.Exit(2)
		}
		svc := advisory.NewService(st)
		ver, err := svc.ImportOfflineBundle(ctx, *bundle, *sha, *force)
		if err != nil {
			fmt.Fprintf(os.Stderr, "import failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Offline OSV dataset activated cleanly at version %d\n", ver)

	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Println("Usage: admin <reset-password|revoke-reset|osv-import> [flags]")
}
