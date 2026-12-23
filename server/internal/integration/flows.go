package integration

import (
	"io"
	"net/http"
	"openxdr/server/internal/flowinput"
	"time"
)

func (s *Service) flowEvents(w http.ResponseWriter, r *http.Request) {
	p := r.Context().Value(principalKey{}).(principal)
	if len(p.Groups) != 1 {
		Error(w, 403, "forbidden", "writing flows requires exactly one authorized group")
		return
	}
	if s.Flows == nil {
		Error(w, 503, "unavailable", "flow ingest is temporarily unavailable")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
	if err != nil {
		Error(w, 413, "payload_too_large", "the body could not be read or is over 256 KiB")
		return
	}
	event, err := flowinput.Parse(r.PathValue("source"), raw)
	if err != nil {
		Error(w, 400, "invalid_argument", err.Error())
		return
	}
	origin := flowinput.Origin{Observer: p.Integration.ID.String(), GroupID: p.Groups[0], Received: time.Now().UTC()}
	if err := s.Flows(r.Context(), origin, event); err != nil {
		Error(w, 503, "unavailable", "the flow could not be accepted; keep it and retry")
		return
	}
	w.WriteHeader(http.StatusAccepted)
}
