package storage

import (
	"fmt"
	"strings"
	"time"

	"trace-panel/internal/model"
)

// RecordSecurityEvent coalesces repeated bursts within a 60-second window per (source_ip, category, site_id)
// to prevent attack floods from bloating SQLite while preserving accurate hit_count totals.
func (e *Engine) RecordSecurityEvent(ev model.SecurityEvent) error {
	if ev.Timestamp <= 0 {
		ev.Timestamp = time.Now().Unix()
	}
	if ev.HitCount <= 0 {
		ev.HitCount = 1
	}
	if ev.NodeID == "" {
		ev.NodeID = "local"
	}
	autoBanInt := 0
	if ev.AutoBanned {
		autoBanInt = 1
	}

	windowStart := ev.Timestamp - 60
	var existingID int64
	err := e.statsDB.QueryRow(`
		SELECT id FROM security_events
		WHERE source_ip = ? AND category = ? AND site_id = ? AND ts >= ?
		ORDER BY id DESC LIMIT 1`,
		ev.SourceIP, ev.Category, ev.SiteID, windowStart,
	).Scan(&existingID)

	if err == nil && existingID > 0 {
		_, err = e.statsDB.Exec(`
			UPDATE security_events
			SET hit_count = hit_count + ?, ts = ?, auto_banned = MAX(auto_banned, ?), payload_snippet = ?
			WHERE id = ?`,
			ev.HitCount, ev.Timestamp, autoBanInt, ev.PayloadSnippet, existingID,
		)
		return err
	}

	_, err = e.statsDB.Exec(`
		INSERT INTO security_events (
			ts, node_id, site_id, site_name, category, severity, attack_label,
			source_ip, country, province, city, isp, method, target_uri,
			payload_snippet, auto_banned, hit_count
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		ev.Timestamp, ev.NodeID, ev.SiteID, ev.SiteName, ev.Category, ev.Severity, ev.AttackLabel,
		ev.SourceIP, ev.Country, ev.Province, ev.City, ev.ISP, ev.Method, ev.TargetURI,
		ev.PayloadSnippet, autoBanInt, ev.HitCount,
	)
	return err
}

func (e *Engine) ListSecurityEvents(siteID, category, severity, searchIP string, startTS, endTS int64, page, pageSize int) ([]model.SecurityEvent, int64, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 || pageSize > 200 {
		pageSize = 50
	}
	var conds []string
	var args []any

	if startTS > 0 {
		conds = append(conds, "ts >= ?")
		args = append(args, startTS)
	}
	if endTS > 0 {
		conds = append(conds, "ts <= ?")
		args = append(args, endTS)
	}
	if siteID != "" && siteID != "all" {
		conds = append(conds, "(site_id = ? OR site_id = 'host')")
		args = append(args, siteID)
	}
	if category != "" && category != "all" {
		conds = append(conds, "category = ?")
		args = append(args, category)
	}
	if severity != "" && severity != "all" {
		conds = append(conds, "severity = ?")
		args = append(args, severity)
	}
	if searchIP != "" {
		conds = append(conds, "source_ip LIKE ?")
		args = append(args, "%"+searchIP+"%")
	}

	where := "1=1"
	if len(conds) > 0 {
		where = strings.Join(conds, " AND ")
	}

	var total int64
	_ = e.statsDB.QueryRow(fmt.Sprintf(`SELECT COUNT(*) FROM security_events WHERE %s`, where), args...).Scan(&total)

	offset := (page - 1) * pageSize
	qArgs := append(append([]any{}, args...), pageSize, offset)
	rows, err := e.statsDB.Query(fmt.Sprintf(`
		SELECT id, ts, node_id, site_id, site_name, category, severity, attack_label,
		       source_ip, country, province, city, isp, method, target_uri,
		       payload_snippet, auto_banned, hit_count
		FROM security_events WHERE %s ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`, where), qArgs...)
	if err != nil {
		return []model.SecurityEvent{}, 0, err
	}
	defer rows.Close()

	var out []model.SecurityEvent
	for rows.Next() {
		var ev model.SecurityEvent
		var banned int
		if rows.Scan(
			&ev.ID, &ev.Timestamp, &ev.NodeID, &ev.SiteID, &ev.SiteName,
			&ev.Category, &ev.Severity, &ev.AttackLabel,
			&ev.SourceIP, &ev.Country, &ev.Province, &ev.City, &ev.ISP,
			&ev.Method, &ev.TargetURI, &ev.PayloadSnippet, &banned, &ev.HitCount,
		) == nil {
			ev.AutoBanned = banned == 1
			out = append(out, ev)
		}
	}
	if out == nil {
		out = []model.SecurityEvent{}
	}
	return out, total, nil
}

// GetAttackPosture aggregates multi-dimensional attack KPIs, China/World geo heatmaps, and live flyline vectors.
func (e *Engine) GetAttackPosture(siteID string, startTS, endTS int64) map[string]any {
	var conds []string
	var args []any
	if startTS > 0 {
		conds = append(conds, "ts >= ?")
		args = append(args, startTS)
	}
	if endTS > 0 {
		conds = append(conds, "ts <= ?")
		args = append(args, endTS)
	}
	if siteID != "" && siteID != "all" {
		conds = append(conds, "(site_id = ? OR site_id = 'host')")
		args = append(args, siteID)
	}
	where := "1=1"
	if len(conds) > 0 {
		where = strings.Join(conds, " AND ")
	}

	var totalHits, eventCount, autoBanned, uniqueIPs int64
	_ = e.statsDB.QueryRow(fmt.Sprintf(`
		SELECT COALESCE(SUM(hit_count),0), COUNT(*),
		       COALESCE(SUM(CASE WHEN auto_banned=1 THEN 1 ELSE 0 END),0),
		       COUNT(DISTINCT source_ip)
		FROM security_events WHERE %s`, where), args...).Scan(&totalHits, &eventCount, &autoBanned, &uniqueIPs)

	// 1. Category breakdown
	type catItem struct {
		Category string `json:"category"`
		Label    string `json:"label"`
		Hits     int64  `json:"hits"`
		Events   int64  `json:"events"`
	}
	var categories []catItem
	cRows, err := e.statsDB.Query(fmt.Sprintf(`
		SELECT category, MAX(attack_label), SUM(hit_count), COUNT(*)
		FROM security_events WHERE %s
		GROUP BY category ORDER BY SUM(hit_count) DESC`, where), args...)
	if err == nil {
		for cRows.Next() {
			var ci catItem
			if cRows.Scan(&ci.Category, &ci.Label, &ci.Hits, &ci.Events) == nil {
				categories = append(categories, ci)
			}
		}
		cRows.Close()
	}
	if categories == nil {
		categories = []catItem{}
	}

	// 2. China Provincial Attack Distribution
	var chinaMap []model.GeoStat
	pRows, err := e.statsDB.Query(fmt.Sprintf(`
		SELECT province, SUM(hit_count), COUNT(DISTINCT source_ip)
		FROM security_events
		WHERE %s AND country = '中国' AND province != '' AND province != '内网IP'
		GROUP BY province ORDER BY SUM(hit_count) DESC`, where), args...)
	if err == nil {
		for pRows.Next() {
			var g model.GeoStat
			if pRows.Scan(&g.Name, &g.Requests, &g.IPCount) == nil {
				chinaMap = append(chinaMap, g)
			}
		}
		pRows.Close()
	}
	if chinaMap == nil {
		chinaMap = []model.GeoStat{}
	}

	// 3. Global Country Attack Distribution
	var worldMap []model.GeoStat
	wRows, err := e.statsDB.Query(fmt.Sprintf(`
		SELECT country, SUM(hit_count), COUNT(DISTINCT source_ip)
		FROM security_events
		WHERE %s AND country != '' AND country != '本地网络'
		GROUP BY country ORDER BY SUM(hit_count) DESC`, where), args...)
	if err == nil {
		for wRows.Next() {
			var g model.GeoStat
			if wRows.Scan(&g.Name, &g.Requests, &g.IPCount) == nil {
				worldMap = append(worldMap, g)
			}
		}
		wRows.Close()
	}
	if worldMap == nil {
		worldMap = []model.GeoStat{}
	}

	// 4. Active Flyline Origins (top recent distinct origins for animated arcs)
	type flyVector struct {
		SourceIP    string `json:"source_ip"`
		Country     string `json:"country"`
		Province    string `json:"province"`
		City        string `json:"city"`
		Category    string `json:"category"`
		AttackLabel string `json:"attack_label"`
		Severity    string `json:"severity"`
		Hits        int64  `json:"hits"`
		LastTS      int64  `json:"last_ts"`
	}
	var flylines []flyVector
	fRows, err := e.statsDB.Query(fmt.Sprintf(`
		SELECT source_ip, MAX(country), MAX(province), MAX(city), MAX(category),
		       MAX(attack_label), MAX(severity), SUM(hit_count), MAX(ts)
		FROM security_events
		WHERE %s AND country != '本地网络'
		GROUP BY country, province
		ORDER BY MAX(ts) DESC, SUM(hit_count) DESC LIMIT 30`, where), args...)
	if err == nil {
		for fRows.Next() {
			var fv flyVector
			if fRows.Scan(&fv.SourceIP, &fv.Country, &fv.Province, &fv.City, &fv.Category, &fv.AttackLabel, &fv.Severity, &fv.Hits, &fv.LastTS) == nil {
				flylines = append(flylines, fv)
			}
		}
		fRows.Close()
	}
	if flylines == nil {
		flylines = []flyVector{}
	}

	return map[string]any{
		"total_hits":      totalHits,
		"event_count":     eventCount,
		"auto_banned":     autoBanned,
		"unique_ips":      uniqueIPs,
		"categories":      categories,
		"china_provinces": chinaMap,
		"world_countries": worldMap,
		"flylines":        flylines,
		"defended_region": e.GetSettings().Security.DefendedRegion,
	}
}
