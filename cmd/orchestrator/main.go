package main

import (
	"flag"
	"log"
	"net/http"

	"agent_capability_broker/internal/audit"
	"agent_capability_broker/internal/auth"
	"agent_capability_broker/internal/auth/centralized"
	"agent_capability_broker/internal/auth/decentralized"
	"agent_capability_broker/internal/credentials"
	httpserver "agent_capability_broker/internal/http"
)

func main() {
	addr := flag.String("addr", ":8080", "HTTP listen address")
	secret := flag.String("secret", "dev-secret-change-me", "HMAC secret for decentralized macaroon signatures")
	flag.Parse()

	a := audit.NewStore()
	credBroker := credentials.NewBroker(credentials.NewMemoryStore(), a)
	engines := map[string]auth.Engine{
		"centralized":   centralized.NewEngine(centralized.NewService(a)),
		"decentralized": decentralized.NewEngine(decentralized.NewService(*secret, a)),
	}

	srv := httpserver.New("decentralized", engines, a, credBroker)
	log.Printf("listening on %s (modes=centralized,decentralized)", *addr)
	if err := http.ListenAndServe(*addr, srv.Handler()); err != nil {
		log.Fatal(err)
	}
}
