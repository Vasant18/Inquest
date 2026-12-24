package query

import (
	"time"

	"github.com/Vasant18/inquest/incident"
)

// The exported queries: each calls the query itself and sweeps what it returns.

func (e *Engine) Events(f EventFilter) (EventPage, error) {
	v, err := e.qEvents(f)
	return sweep(v), err
}

func (e *Engine) Event(id string) (EventView, error) {
	v, err := e.qEvent(id)
	return sweep(v), err
}

func (e *Engine) Window(id string, before, after time.Duration, limit int) (EventPage, error) {
	v, err := e.qWindow(id, before, after, limit)
	return sweep(v), err
}

func (e *Engine) Entity(id string) (EntityView, error) {
	v, err := e.qEntity(id)
	return sweep(v), err
}

func (e *Engine) Timeline(id string, after, before string, limit int, cursor string) (EventPage, error) {
	v, err := e.qTimeline(id, after, before, limit, cursor)
	return sweep(v), err
}

func (e *Engine) Find(text, kind string, limit int) []EntityView {
	return sweep(e.qFind(text, kind, limit))
}

func (e *Engine) Findings(f FindingFilter) ([]FindingView, error) {
	v, err := e.qFindings(f)
	return sweep(v), err
}

func (e *Engine) Finding(id string) (FindingView, error) {
	v, err := e.qFinding(id)
	return sweep(v), err
}

func (e *Engine) Incidents() []IncidentBrief { return sweep(e.qIncidents()) }

func (e *Engine) Incident(id string) (incident.Incident, error) {
	v, err := e.qIncident(id)
	return sweep(v), err
}

func (e *Engine) Backups(host string) []BackupView { return sweep(e.qBackups(host)) }

func (e *Engine) Indicator(value string, limit int) (IndicatorView, error) {
	v, err := e.qIndicator(value, limit)
	return sweep(v), err
}

func (e *Engine) Overview() Overview { return sweep(e.qOverview()) }
