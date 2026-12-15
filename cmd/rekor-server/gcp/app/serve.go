//
// Copyright 2025 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package app

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"log/slog"
	"os"
	"time"

	clog "github.com/chainguard-dev/clog/gcp"
	"github.com/sigstore/fulcio/pkg/config"
	"k8s.io/klog/v2"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"sigs.k8s.io/release-utils/version"

	"github.com/sigstore/rekor-tiles/v2/internal/algorithmregistry"
	"github.com/sigstore/rekor-tiles/v2/internal/cli"
	"github.com/sigstore/rekor-tiles/v2/internal/server"
	signerconfig "github.com/sigstore/rekor-tiles/v2/internal/signerverifier/config"
	"github.com/sigstore/rekor-tiles/v2/internal/tessera"
	gcpDriver "github.com/sigstore/rekor-tiles/v2/internal/tessera/gcp"
	"github.com/sigstore/rekor-tiles/v2/internal/tessera/gcp/signerverifier"
	"github.com/sigstore/rekor-tiles/v2/pkg/note"
	"github.com/sigstore/sigstore/pkg/signature/options"
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "start the Rekor server",
	Long:  "start the Rekor server\n\n" + cli.EnvHelp,
	Run: func(cmd *cobra.Command, _ []string) {
		runServer(cmd, false)
	},
}

var serveIdentityCmd = &cobra.Command{
	Use:   "serve-identity",
	Short: "start the Rekor identity usage server (unstable, do not use in production)",
	Long:  "start the Rekor identity usage server (unstable, do not use in production)\n\n" + cli.EnvHelp,
	Run: func(cmd *cobra.Command, _ []string) {
		runServer(cmd, true)
	},
}

func runServer(cmd *cobra.Command, isIdentity bool) {
	if err := cli.SetFlagsFromEnv(cmd.Flags()); err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}
	if err := viper.BindPFlags(cmd.Flags()); err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}

	ctx := cmd.Context()

	logLevel := slog.LevelInfo
	if err := logLevel.UnmarshalText([]byte(viper.GetString("log-level"))); err != nil {
		slog.Error("invalid log-level specified; must be one of 'debug', 'info', 'error', or 'warn'")
		os.Exit(1)
	}
	slog.SetDefault(slog.New(clog.NewHandler(logLevel)))

	// tessera uses klog so pipe all klog messages to be written through slog
	klog.SetSlogLogger(slog.Default())

	slog.Info("starting rekor-server", "version", version.GetVersionInfo(), "identity_mode", isIdentity)

	signerOpts, err := signerconfig.OptionsFromViper(viper.GetViper(),
		signerverifier.KMSRPCOptions(viper.GetUint("gcp-kms-retries"), time.Duration(viper.GetUint32("gcp-kms-timeout"))*time.Second)...)
	if err != nil {
		signerconfig.LogError(err)
		os.Exit(1)
	}
	signer, err := signerverifier.New(ctx, signerOpts...)
	if err != nil {
		slog.Error("failed to initialize signer", "error", err)
		os.Exit(1)
	}
	pubKey, err := signer.PublicKey(options.WithContext(ctx))
	if err != nil {
		slog.Error("failed to get public key from signing key", "error", err)
		os.Exit(1)
	}
	der, err := x509.MarshalPKIXPublicKey(pubKey)
	if err != nil {
		slog.Error("failed to marshal public key to DER", "error", err)
		os.Exit(1)
	}
	slog.Info("Loaded signing key", "pubkey in base64 DER", base64.StdEncoding.EncodeToString(der))

	appendOptions, err := tessera.NewAppendOptions(ctx, viper.GetString("hostname"), signer)
	if err != nil {
		slog.Error("failed to initialize append options", "error", err)
		os.Exit(1)
	}

	readOnly := viper.GetBool("read-only")
	var tesseraStorage tessera.Storage
	shutdownFn := func(_ context.Context) error { return nil }
	// if in read-only mode, don't start the appender, because we don't want new checkpoints being published.
	if !readOnly {
		driverConfig := gcpDriver.DriverConfiguration{
			Hostname:            viper.GetString("hostname"),
			GCPBucket:           viper.GetString("gcp-bucket"),
			GCPSpannerDB:        viper.GetString("gcp-spanner"),
			PersistentAntispam:  viper.GetBool("persistent-antispam"),
			ASMaxBatchSize:      viper.GetUint("antispam-max-batch-size"),
			ASPushbackThreshold: viper.GetUint("antispam-pushback-threshold"),
		}
		tesseraDriver, persistentAntispam, err := gcpDriver.NewDriver(ctx, driverConfig)
		if err != nil {
			slog.Error("failed to initialize driver", "error", err)
			os.Exit(1)
		}
		appendOptions = tessera.WithLifecycleOptions(appendOptions, viper.GetUint("batch-max-size"), viper.GetDuration("batch-max-age"), viper.GetDuration("checkpoint-interval"), viper.GetUint("pushback-max-outstanding"))
		appendOptions = tessera.WithAntispamOptions(appendOptions, viper.GetUint("antispam-in-memory-size"), persistentAntispam)
		if wpf := viper.GetString("witness-policy-path"); wpf != "" {
			f, err := os.ReadFile(wpf)
			if err != nil {
				slog.Error("failed to read witness policy file", "file", wpf, "error", err)
				os.Exit(1)
			}
			appendOptions, err = tessera.WithWitnessing(appendOptions, f)
			if err != nil {
				slog.Error("failed to initialize witnessing", "error", err)
				os.Exit(1)
			}
		}
		tesseraStorage, shutdownFn, err = tessera.NewStorage(ctx, viper.GetString("hostname"), tesseraDriver, appendOptions, viper.GetInt("tile-cache-size"))
		if err != nil {
			slog.Error("failed to initialize tessera storage", "error", err)
			os.Exit(1)
		}
	}
	var rekorServer server.Registrar
	if isIdentity {
		oidcConfigPath := viper.GetString("oidc-config")
		if oidcConfigPath == "" {
			slog.Error("--oidc-config must be set")
			os.Exit(1)
		}
		f, err := os.ReadFile(oidcConfigPath)
		if err != nil {
			slog.Error("failed to read oidc config file", "file", oidcConfigPath, "error", err)
			os.Exit(1)
		}
		oidcConfig, err := config.Read(f)
		if err != nil {
			slog.Error("failed to load oidc config", "error", err)
			os.Exit(1)
		}
		slog.Info("OIDC config loaded", "path", oidcConfigPath)

		algorithmRegistry, err := algorithmregistry.IdentityAlgorithmRegistry(viper.GetStringSlice("client-signing-algorithms"))
		if err != nil {
			slog.Error("failed to get algorithm registry", "error", err)
			os.Exit(1)
		}
		rekorServer = server.NewIdentityServer(tesseraStorage, readOnly, algorithmRegistry, oidcConfig)
	} else {
		// Compute log ID for TransparencyLogEntry, to be used by clients to look up
		// the correct instance in a trust root. Log ID is equivalent to the non-truncated
		// hash of the public key and origin per the signed-note C2SP spec.
		_, logID, err := note.KeyHash(viper.GetString("hostname"), pubKey)
		if err != nil {
			slog.Error("failed to get log ID", "error", err)
			os.Exit(1)
		}
		algorithmRegistry, err := algorithmregistry.AlgorithmRegistry(viper.GetStringSlice("client-signing-algorithms"))
		if err != nil {
			slog.Error("failed to get algorithm registry", "error", err)
			os.Exit(1)
		}
		rekorServer = server.NewServer(tesseraStorage, readOnly, algorithmRegistry, logID)
	}

	server.Serve(
		ctx,
		server.NewHTTPConfig(
			server.WithHTTPPort(viper.GetInt("http-port")),
			server.WithHTTPHost(viper.GetString("http-address")),
			server.WithHTTPTimeout(viper.GetDuration("server-timeout")),
			server.WithHTTPIdleTimeout(viper.GetDuration("server-idle-timeout")),
			server.WithHTTPMaxRequestBodySize(viper.GetInt("max-request-body-size")),
			server.WithHTTPMetricsPort(viper.GetInt("http-metrics-port")),
			server.WithHTTPTLSCredentials(viper.GetString("http-tls-cert-file"), viper.GetString("http-tls-key-file")),
			server.WithGRPCTLSCredentials(viper.GetString("grpc-tls-cert-file")),
			server.WithGCPSupport(true),
		),
		server.NewGRPCConfig(
			server.WithGRPCPort(viper.GetInt("grpc-port")),
			server.WithGRPCHost(viper.GetString("grpc-address")),
			server.WithGRPCTimeout(viper.GetDuration("server-timeout")),
			server.WithGRPCIdleTimeout(viper.GetDuration("server-idle-timeout")),
			server.WithGRPCMaxMessageSize(viper.GetInt("max-request-body-size")),
			server.WithGRPCLogLevel(logLevel, viper.GetBool("request-response-logging")),
			server.WithTLSCredentials(viper.GetString("grpc-tls-cert-file"), viper.GetString("grpc-tls-key-file")),
		),
		viper.GetDuration("tlog-timeout"),
		rekorServer,
		shutdownFn,
	)
}

func addFlags(cmd *cobra.Command, isIdentity bool) {
	var err error
	if isIdentity {
		err = cli.InitializeIdentity(cmd)
	} else {
		err = cli.Initialize(cmd)
	}
	if err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}

	// gcp configs
	cmd.Flags().String("gcp-bucket", "", "GCS bucket for tile and checkpoint storage")
	cmd.Flags().String("gcp-spanner", "", "Spanner database URI")

	// checkpoint signing configs
	cmd.Flags().String("signer-filepath", "", "path to the signing key")
	cmd.Flags().String("signer-password", "", "password to decrypt the signing key")
	cmd.Flags().String("signer-kmskey", "", "URI of the KMS key, in the form of gcpkms://keyname")
	cmd.Flags().String("signer-kmshash", "sha256", "hash algorithm used by the KMS")
	cmd.Flags().String("signer-tink-kek-uri", "", "encryption key for decrypting Tink keyset, in the form gcp-kms://keyname")
	cmd.Flags().String("signer-tink-keyset-path", "", "path to encrypted Tink keyset")
	cmd.Flags().Uint("gcp-kms-retries", 0, "number of retries for GCP KMS requests")
	cmd.Flags().Uint32("gcp-kms-timeout", 0, "sets the RPC timeout per call for GCP KMS requests in seconds, defaults to 0 (no timeout)")
}

func init() {
	addFlags(serveCmd, false)
	rootCmd.AddCommand(serveCmd)

	addFlags(serveIdentityCmd, true)
	rootCmd.AddCommand(serveIdentityCmd)
}
