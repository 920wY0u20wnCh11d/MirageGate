package webhook

import (
	"context"
	"log"
	"math"
	"time"

	"miragegate/ioc-engine/internal/store"
)

// Worker drains the persisted webhook retry queue with bounded exponential
// backoff and dead-lettering.
type Worker struct {
	Store      *store.Store
	Sender     *Sender
	MaxRetries int
	Base       time.Duration
	MaxBackoff time.Duration
	Interval   time.Duration
	Logger     *log.Logger
	Verbose    bool
}

func (w *Worker) Run(ctx context.Context) {
	interval := w.Interval
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if _, err := w.ProcessOnce(ctx); err != nil && ctx.Err() == nil {
			w.logf("webhook queue error: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (w *Worker) ProcessOnce(ctx context.Context) (int, error) {
	jobs, err := w.Store.ClaimDueWebhooks(ctx, time.Now().UTC(), 10)
	if err != nil {
		return 0, err
	}
	for _, job := range jobs {
		err := w.Sender.Send(ctx, job.Target, []byte(job.Payload))
		if err == nil {
			if markErr := w.Store.MarkWebhookSent(ctx, job.ID); markErr != nil {
				return 0, markErr
			}
			if w.Verbose {
				w.logf("[verbose] webhook sent id=%d ip=%s tier=%s target=%s", job.ID, job.IP, job.Tier, job.Target)
			}
			continue
		}
		attempts := job.Attempts + 1
		// max_retries is the number of retries after the initial attempt.
		if attempts > w.maxRetries() {
			if markErr := w.Store.MarkWebhookDead(ctx, job.ID, attempts, err.Error()); markErr != nil {
				return 0, markErr
			}
			w.logf("webhook dead-lettered after %d attempts: %v", attempts, err)
			continue
		}
		next := time.Now().UTC().Add(w.backoff(attempts))
		if markErr := w.Store.MarkWebhookRetry(ctx, job.ID, attempts, next, err.Error()); markErr != nil {
			return 0, markErr
		}
		if w.Verbose {
			w.logf("[verbose] webhook retry scheduled id=%d ip=%s tier=%s attempt=%d next=%s err=%v",
				job.ID, job.IP, job.Tier, attempts, next.Format(time.RFC3339), err)
		}
	}
	return len(jobs), nil
}

func (w *Worker) maxRetries() int {
	// 0 is a valid configuration ("no retries after the first attempt");
	// only a negative value means "use the default".
	if w.MaxRetries < 0 {
		return 5
	}
	return w.MaxRetries
}

func (w *Worker) backoff(attempts int) time.Duration {
	base := w.Base
	if base <= 0 {
		base = 5 * time.Second
	}
	multiplier := math.Pow(2, float64(attempts-1))
	delay := time.Duration(float64(base) * multiplier)
	capDelay := w.MaxBackoff
	if capDelay <= 0 {
		capDelay = 5 * time.Minute
	}
	if delay > capDelay {
		delay = capDelay
	}
	return delay
}

func (w *Worker) logf(format string, args ...any) {
	if w.Logger != nil {
		w.Logger.Printf(format, args...)
	}
}
