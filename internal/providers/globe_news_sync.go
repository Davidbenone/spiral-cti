package providers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"sync"
	"time"
)

const globeRSSInterval = 30 * time.Minute

func refreshStatus(manual bool, succeeded, failed int, err error) string {
	switch {
	case err != nil:
		return "Refresh failed"
	case failed > 0:
		return fmt.Sprintf("Feeds: %d OK, %d failed", succeeded, failed)
	case succeeded > 0 || manual:
		return fmt.Sprintf("Feeds updated: %d", succeeded)
	default:
		return ""
	}
}

func refreshGlobeCatalog(ctx context.Context, db *sql.DB, force bool, fetch func(context.Context, string, string) ([]byte, int, error)) (succeeded, failed int, err error) {
	sources, err := readNewsSources()
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return 0, 0, err
	}
	type rssSource struct{ provider, name, url string }
	feeds := []rssSource{{"thn", "The Hacker News", thnFeed}}
	seen := map[string]bool{thnFeed: true}
	for _, source := range sources {
		if source.Name == "" || source.Feed == "" || seen[source.Feed] {
			continue
		}
		feeds = append(feeds, rssSource{"rss:" + source.Name, source.Name, source.Feed})
		seen[source.Feed] = true
	}

	if !force {
		fresh, err := freshGlobeFeeds(ctx, db)
		if err != nil {
			return 0, 0, err
		}
		due := feeds[:0]
		for _, feed := range feeds {
			if !fresh[feed.provider] {
				due = append(due, feed)
			}
		}
		feeds = due
	}
	if len(feeds) == 0 {
		return 0, 0, nil
	}

	// Limit concurrent requests and use a single writer for the shared cache.
	type rssResult struct {
		provider string
		raw      []byte
	}
	results := make(chan rssResult, min(3, len(feeds)))
	var workers sync.WaitGroup
	for offset := range cap(results) {
		workers.Go(func() {
			for i := offset; i < len(feeds); i += cap(results) {
				feed := feeds[i]
				if ctx.Err() != nil {
					return
				}
				request, stop := context.WithTimeout(ctx, 5*time.Second)
				raw, count, err := fetch(request, feed.name, feed.url)
				stop()
				if err != nil || count == 0 {
					raw = nil
				}
				results <- rssResult{feed.provider, raw}
			}
		})
	}
	go func() {
		workers.Wait()
		close(results)
	}()
	for result := range results {
		if result.raw == nil || storeRSS(ctx, db, result.provider, result.raw) != nil {
			failed++
		} else {
			succeeded++
		}
	}
	return succeeded, failed, ctx.Err()
}

func freshGlobeFeeds(ctx context.Context, db *sql.DB) (map[string]bool, error) {
	now := time.Now()
	rows, err := db.QueryContext(ctx, `SELECT provider FROM provider_cache
		WHERE kind='news' AND value='rss' AND fetched>? AND fetched<=?`, now.Add(-globeRSSInterval).Unix(), now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	fresh := make(map[string]bool)
	for rows.Next() {
		var provider string
		if err := rows.Scan(&provider); err != nil {
			return nil, err
		}
		fresh[provider] = true
	}
	return fresh, rows.Err()
}
