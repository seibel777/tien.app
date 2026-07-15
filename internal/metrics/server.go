package metrics

import (
	"context"
	"net"
	"net/http"
)

func StartServer(ctx context.Context, addr string, collector *Collector) (string, func(), error) {
	mux := http.NewServeMux()
	mux.Handle("/metrics", collector)

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return "", nil, err
	}

	srv := &http.Server{Handler: mux}
	stop := func() {
		_ = srv.Shutdown(context.Background())
	}

	go func() {
		<-ctx.Done()
		stop()
	}()

	go func() {
		_ = srv.Serve(listener)
	}()

	return listener.Addr().String(), stop, nil
}
