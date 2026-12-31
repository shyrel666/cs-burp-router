package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"cs-burp-router/internal/forwarder"
	"cs-burp-router/internal/socks5"
	"cs-burp-router/internal/web"
)

var version = "dev"

func main() {
	var opts Options
	flag.StringVar(&opts.ListenAddr, "listen", socks5.DefaultListenAddr, "Local SOCKS5 listen address (host:port)")
	flag.StringVar(&opts.BurpAddr, "burp", forwarder.DefaultBurpAddr, "Burp Suite proxy address (host:port)")
	flag.StringVar(&opts.WebAddr, "web", web.DefaultListenAddr, "Local Web dashboard listen address (host:port)")
	flag.StringVar(&opts.BridgeBin, "bridge-bin", "", "Optional path to ProxyBridge_CLI.exe")
	flag.BoolVar(&opts.NoBrowser, "no-browser", false, "Print dashboard URL without launching a browser")
	flag.StringVar(&opts.ConfigPath, "config", "", "Configuration file (default: cs-burp-router.json beside the executable)")
	flag.BoolVar(&opts.NoConfig, "no-config", false, "Disable configuration file reads and writes")
	flag.Parse()
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "burp" {
			opts.BurpExplicit = true
		}
	})
	opts.Logger = log.New(os.Stdout, "[cs-burp-router] ", log.LstdFlags|log.Lmicroseconds)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := Run(ctx, opts); err != nil {
		opts.Logger.Fatal(err)
	}
}
