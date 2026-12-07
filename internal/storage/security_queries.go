package storage

import (
	"crypto/sha1"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"trace-panel/internal/model"
)

func (e *Engine) syncLegacyWhitelistIPs(ips []string) {
	now := time.Now().Unix()
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		h := sha1.Sum([]byte("ip:" + ip))
		id := "wl_" + hex.EncodeToString(h[:6])
		remark := "系统默认保护回环地址"
		src := "system"
		if ip != "127.0.0.1" && ip != "::1" {
			remark = "管理员配置白名单"
			src = "manual"
		}
		_, _ = e.statsDB.Exec(`INSERT OR IGNORE INTO whitelist_entries(id, w_type, val, remark, source, created_at) VALUES(?,?,?,?,?,?)`,
			id, "ip", ip, remark, src, now)
	}
}

// ==================== Whitelist CRUD ====================

func (e *Engine) ListWhitelistEntries(wType string) ([]model.WhitelistEntry, error) {
	q := `SELECT id, w_type, val, remark, source, created_at FROM whitelist_entries`
	var args []any
	if wType != "" && wType != "all" {
		q += ` WHERE w_type = ?`
		args = append(args, wType)
	}
	q += ` ORDER BY created_at DESC`
	rows, err := e.statsDB.Query(q, args...)
	if err != nil {
		return []model.WhitelistEntry{}, err
	}
	defer rows.Close()

	var list []model.WhitelistEntry
	for rows.Next() {
		var item model.WhitelistEntry
		if rows.Scan(&item.ID, &item.Type, &item.Value, &item.Remark, &item.Source, &item.CreatedAt) == nil {
			list = append(list, item)
		}
	}
	if list == nil {
		list = []model.WhitelistEntry{}
	}
	return list, nil
}

func (e *Engine) AddWhitelistEntry(wType, val, remark, source string) (*model.WhitelistEntry, error) {
	val = strings.TrimSpace(val)
	if val == "" {
		return nil, fmt.Errorf("白名单内容不能为空")
	}
	if wType != "ip" && wType != "uri" {
		wType = "ip"
	}
	if wType == "ip" {
		if ip := net.ParseIP(val); ip != nil {
			val = ip.String()
		} else if _, network, err := net.ParseCIDR(val); err == nil {
			val = network.String()
		} else {
			return nil, fmt.Errorf("无效的 IP 地址或 CIDR 网段")
		}
	}
	if remark == "" {
		remark = "手动添加豁免白名单"
	}
	if source == "" {
		source = "manual"
	}
	now := time.Now().Unix()
	h := sha1.Sum([]byte(wType + ":" + val))
	id := "wl_" + hex.EncodeToString(h[:6])

	_, err := e.statsDB.Exec(`
		INSERT INTO whitelist_entries(id, w_type, val, remark, source, created_at)
		VALUES(?,?,?,?,?,?)
		ON CONFLICT(val) DO UPDATE SET remark=excluded.remark, source=excluded.source`,
		id, wType, val, remark, source, now)
	if err != nil {
		return nil, err
	}
	if wType == "ip" {
		e.refreshSettingsWhitelistCache()
		// Also purge any previous false-positive unbanned security events from this whitelisted IP if desired
	}
	return &model.WhitelistEntry{
		ID:        id,
		Type:      wType,
		Value:     val,
		Remark:    remark,
		Source:    source,
		CreatedAt: now,
	}, nil
}

func (e *Engine) RemoveWhitelistEntry(idOrVal string) error {
	idOrVal = strings.TrimSpace(idOrVal)
	if idOrVal == "127.0.0.1" || idOrVal == "::1" {
		return fmt.Errorf("禁止移除系统核心本地回环地址保护")
	}
	var val string
	_ = e.statsDB.QueryRow(`SELECT val FROM whitelist_entries WHERE id = ? OR val = ?`, idOrVal, idOrVal).Scan(&val)
	if val == "127.0.0.1" || val == "::1" {
		return fmt.Errorf("禁止移除系统核心本地回环地址保护")
	}
	_, err := e.statsDB.Exec(`DELETE FROM whitelist_entries WHERE id = ? OR val = ?`, idOrVal, idOrVal)
	e.refreshSettingsWhitelistCache()
	return err
}

func (e *Engine) refreshSettingsWhitelistCache() {
	entries, err := e.ListWhitelistEntries("ip")
	if err != nil {
		return
	}
	var ips []string
	for _, it := range entries {
		ips = append(ips, it.Value)
	}
	s := e.GetSettings()
	s.WhitelistIPs = ips
	_ = e.SaveSettings(s)
}

// ==================== Custom Defense Rules CRUD ====================

func (e *Engine) ListCustomRules() ([]model.CustomDefenseRule, error) {
	rows, err := e.statsDB.Query(`SELECT payload, hit_count FROM custom_rules ORDER BY priority ASC, updated_at ASC`)
	if err != nil {
		return []model.CustomDefenseRule{}, err
	}
	defer rows.Close()

	var out []model.CustomDefenseRule
	for rows.Next() {
		var raw string
		var hits int64
		if rows.Scan(&raw, &hits) == nil {
			var r model.CustomDefenseRule
			if json.Unmarshal([]byte(raw), &r) == nil {
				r.HitCount = hits
				out = append(out, r)
			}
		}
	}
	if out == nil {
		out = []model.CustomDefenseRule{}
	}
	return out, nil
}

func (e *Engine) SaveCustomRule(r model.CustomDefenseRule) (*model.CustomDefenseRule, error) {
	now := time.Now().Unix()
	if r.ID == "" {
		r.ID = "rule_" + RandomHex(5)
		r.CreatedAt = now
	}
	r.UpdatedAt = now
	if r.Priority <= 0 {
		if r.Action == "allow" {
			r.Priority = 10
		} else {
			r.Priority = 100
		}
	}
	if r.Threshold <= 0 {
		r.Threshold = 1
	}
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	_, err = e.statsDB.Exec(`
		INSERT INTO custom_rules(id, priority, payload, hit_count, updated_at)
		VALUES(?,?,?,COALESCE((SELECT hit_count FROM custom_rules WHERE id=?),0),?)
		ON CONFLICT(id) DO UPDATE SET priority=excluded.priority, payload=excluded.payload, updated_at=excluded.updated_at`,
		r.ID, r.Priority, string(b), r.ID, r.UpdatedAt)
	return &r, err
}

func (e *Engine) DeleteCustomRule(id string) error {
	_, err := e.statsDB.Exec(`DELETE FROM custom_rules WHERE id = ?`, id)
	return err
}

func (e *Engine) IncrementCustomRuleHit(id string) {
	_, _ = e.statsDB.Exec(`UPDATE custom_rules SET hit_count = hit_count + 1 WHERE id = ?`, id)
}

// ==================== Security Events Storage & Forensics ====================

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
		WHERE source_ip = ? AND category = ? AND site_id = ? AND request_blocked = ? AND ts >= ?
		ORDER BY id DESC LIMIT 1`,
		ev.SourceIP, ev.Category, ev.SiteID, ev.RequestBlocked, windowStart,
	).Scan(&existingID)

	if err == nil && existingID > 0 {
		_, err = e.statsDB.Exec(`
			UPDATE security_events
			SET hit_count = hit_count + ?, ts = ?, auto_banned = MAX(auto_banned, ?),
			    payload_snippet = ?, anomaly_score = MAX(anomaly_score, ?), score_breakdown = ?
			WHERE id = ?`,
			ev.HitCount, ev.Timestamp, autoBanInt, ev.PayloadSnippet, ev.AnomalyScore, ev.ScoreBreakdown, existingID,
		)
		return err
	}

	_, err = e.statsDB.Exec(`
		INSERT INTO security_events (
			ts, node_id, site_id, site_name, category, severity, attack_label,
			rule_id, anomaly_score, score_breakdown,
			source_ip, country, province, city, isp, method, target_uri, user_agent,
			payload_snippet, auto_banned, request_blocked, hit_count
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		ev.Timestamp, ev.NodeID, ev.SiteID, ev.SiteName, ev.Category, ev.Severity, ev.AttackLabel,
		ev.RuleID, ev.AnomalyScore, ev.ScoreBreakdown,
		ev.SourceIP, ev.Country, ev.Province, ev.City, ev.ISP, ev.Method, ev.TargetURI, ev.UserAgent,
		ev.PayloadSnippet, autoBanInt, ev.RequestBlocked, ev.HitCount,
	)
	return err
}

func (e *Engine) ListSecurityEvents(siteID, category, severity, searchIP string, startTS, endTS int64, page, pageSize int) ([]model.SecurityEvent, int64, error) {
	return e.ListSecurityEventsFiltered(siteID, category, severity, searchIP, "", "", startTS, endTS, page, pageSize)
}

func (e *Engine) ListSecurityEventsFiltered(siteID, category, severity, searchIP, location, banStatus string, startTS, endTS int64, page, pageSize int) ([]model.SecurityEvent, int64, error) {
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
		conds = append(conds, "("+siteHistoryPredicate+" OR site_id = 'host')")
		args = append(args, siteID, siteID)
	}
	if category != "" && category != "all" {
		conds = append(conds, "category = ?")
		args = append(args, category)
	}
	if severity != "" && severity != "all" {
		conds = append(conds, "severity = ?")
		args = append(args, severity)
	}
	if strings.TrimSpace(searchIP) != "" {
		conds = append(conds, "source_ip LIKE ?")
		args = append(args, "%"+strings.TrimSpace(searchIP)+"%")
	}
	if loc := strings.TrimSpace(location); loc != "" {
		conds = append(conds, "(country LIKE ? OR province LIKE ? OR city LIKE ? OR isp LIKE ?)")
		pat := "%" + loc + "%"
		args = append(args, pat, pat, pat, pat)
	}
	switch strings.ToLower(strings.TrimSpace(banStatus)) {
	case "banned":
		conds = append(conds, "auto_banned = 1")
	case "alert_only":
		conds = append(conds, "auto_banned = 0 AND request_blocked = 0")
	case "request_blocked":
		conds = append(conds, "request_blocked = 1")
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
		       rule_id, anomaly_score, score_breakdown,
		       source_ip, country, province, city, isp, method, target_uri, user_agent,
		       payload_snippet, auto_banned, request_blocked, hit_count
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
			&ev.RuleID, &ev.AnomalyScore, &ev.ScoreBreakdown,
			&ev.SourceIP, &ev.Country, &ev.Province, &ev.City, &ev.ISP,
			&ev.Method, &ev.TargetURI, &ev.UserAgent, &ev.PayloadSnippet, &banned, &ev.RequestBlocked, &ev.HitCount,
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

// GetSecurityEventForensics returns full details of a single SecurityEvent plus related raw HTTP logs & whitelist state.
func (e *Engine) GetSecurityEventForensics(eventID int64) (map[string]any, error) {
	var ev model.SecurityEvent
	var banned int
	err := e.statsDB.QueryRow(`
		SELECT id, ts, node_id, site_id, site_name, category, severity, attack_label,
		       rule_id, anomaly_score, score_breakdown,
		       source_ip, country, province, city, isp, method, target_uri, user_agent,
		       payload_snippet, auto_banned, request_blocked, hit_count
		FROM security_events WHERE id = ?`, eventID).Scan(
		&ev.ID, &ev.Timestamp, &ev.NodeID, &ev.SiteID, &ev.SiteName,
		&ev.Category, &ev.Severity, &ev.AttackLabel,
		&ev.RuleID, &ev.AnomalyScore, &ev.ScoreBreakdown,
		&ev.SourceIP, &ev.Country, &ev.Province, &ev.City, &ev.ISP,
		&ev.Method, &ev.TargetURI, &ev.UserAgent, &ev.PayloadSnippet, &banned, &ev.RequestBlocked, &ev.HitCount,
	)
	if err != nil {
		return nil, fmt.Errorf("未找到该安全事件记录")
	}
	ev.AutoBanned = banned == 1

	// Query up to 15 related raw access logs from this source IP around the event window
	relatedLogs, _, _ := e.QueryRawLogs(model.LogQueryFilter{
		IP:        ev.SourceIP,
		StartTime: ev.Timestamp - 86400,
		EndTime:   ev.Timestamp + 3600,
		Page:      1,
		PageSize:  15,
	})

	var wlID string
	_ = e.statsDB.QueryRow(`SELECT id FROM whitelist_entries WHERE w_type='ip' AND val=?`, ev.SourceIP).Scan(&wlID)
	var uriWlID string
	if ev.TargetURI != "" {
		cleanPath := strings.Split(ev.TargetURI, "?")[0]
		_ = e.statsDB.QueryRow(`SELECT id FROM whitelist_entries WHERE w_type='uri' AND val=?`, cleanPath).Scan(&uriWlID)
	}

	return map[string]any{
		"event":           ev,
		"related_logs":    relatedLogs,
		"ip_whitelisted":  wlID != "",
		"uri_whitelisted": uriWlID != "",
	}, nil
}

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
		conds = append(conds, "("+siteHistoryPredicate+" OR site_id = 'host')")
		args = append(args, siteID, siteID)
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

// IsIPWhitelisted checks both exact IP and CIDR ranges in whitelist_entries plus legacy WhitelistIPs.
func (e *Engine) IsIPWhitelisted(targetIP string) bool {
	targetIP = strings.TrimSpace(targetIP)
	if targetIP == "" {
		return false
	}
	parsed := net.ParseIP(targetIP)
	entries, _ := e.ListWhitelistEntries("ip")
	for _, it := range entries {
		v := strings.TrimSpace(it.Value)
		if v == targetIP {
			return true
		}
		if parsed != nil && strings.Contains(v, "/") {
			if _, cidr, err := net.ParseCIDR(v); err == nil && cidr.Contains(parsed) {
				return true
			}
		}
	}
	for _, wl := range e.GetSettings().WhitelistIPs {
		wl = strings.TrimSpace(wl)
		if wl == targetIP {
			return true
		}
		if parsed != nil && strings.Contains(wl, "/") {
			if _, cidr, err := net.ParseCIDR(wl); err == nil && cidr.Contains(parsed) {
				return true
			}
		}
	}
	return false
}

// GetFakeSpiderIPs returns top IPs spoofing search engine spider User-Agents without matching official CIDRs/FCrDNS.
func (e *Engine) GetFakeSpiderIPs(nodeID, siteID string, startTS, endTS int64, limit int) []model.FakeSpiderRecord {
	return e.GetFakeSpiderIPsFiltered(nodeID, siteID, startTS, endTS, "", "", limit)
}

func (e *Engine) GetFakeSpiderIPsFiltered(nodeID, siteID string, startTS, endTS int64, ip, location string, limit int) []model.FakeSpiderRecord {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	whereClause, baseArgs := buildSiteWhere(nodeID, siteID)
	sDay, eDay := dayRangeStrings(startTS, endTS)
	args := append([]any{}, baseArgs...)
	if ip = strings.TrimSpace(ip); ip != "" {
		whereClause += " AND ip LIKE ?"
		args = append(args, "%"+ip+"%")
	}
	if location = strings.TrimSpace(location); location != "" {
		whereClause += " AND (country LIKE ? OR province LIKE ?)"
		args = append(args, "%"+location+"%", "%"+location+"%")
	}
	q := fmt.Sprintf(`
		SELECT ip, MAX(claimed_name), MAX(country), MAX(province), MAX(isp), SUM(requests), MAX(last_seen)
		FROM daily_fake_spiders
		WHERE %s AND day_str >= ? AND day_str <= ?
		GROUP BY ip ORDER BY SUM(requests) DESC LIMIT ?`, whereClause)
	args = append(args, sDay, eDay, limit)
	rows, err := e.statsDB.Query(q, args...)
	if err != nil {
		return []model.FakeSpiderRecord{}
	}
	defer rows.Close()

	blockedSet := e.GetBlockedIPSet()
	var out []model.FakeSpiderRecord
	for rows.Next() {
		var r model.FakeSpiderRecord
		if rows.Scan(&r.IP, &r.ClaimedName, &r.Country, &r.Province, &r.ISP, &r.Requests, &r.LastSeen) == nil {
			r.IsBlocked = blockedSet[r.IP]
			out = append(out, r)
		}
	}
	if out == nil {
		out = []model.FakeSpiderRecord{}
	}
	return out
}

// GetRefererStats returns traffic source domains & flags external static-asset bandwidth hotlinkers.
func (e *Engine) GetRefererStats(nodeID, siteID string, startTS, endTS int64, limit int) []model.RefererStat {
	return e.GetRefererStatsFiltered(nodeID, siteID, startTS, endTS, "", "", limit)
}

// GetRefererStatsFiltered filters referer domains by channel category (or "hotlink") and domain search keyword.
func (e *Engine) GetRefererStatsFiltered(nodeID, siteID string, startTS, endTS int64, category, search string, limit int) []model.RefererStat {
	if limit <= 0 || limit > 200 {
		limit = 80
	}
	cat := strings.ToLower(strings.TrimSpace(category))
	searchLow := strings.ToLower(strings.TrimSpace(search))
	whereClause, baseArgs := buildSiteWhere(nodeID, siteID)
	sDay, eDay := dayRangeStrings(startTS, endTS)
	args := append(baseArgs, sDay, eDay)
	searchClause := ""
	if searchLow != "" {
		searchClause = " AND instr(lower(ref_domain), ?) > 0"
		args = append(args, searchLow)
	}
	limitClause := ""
	if cat == "" || cat == "all" {
		limitClause = " LIMIT ?"
		args = append(args, limit)
	}
	q := fmt.Sprintf(`
		SELECT ref_domain, SUM(requests), SUM(bytes_sent), SUM(static_requests), SUM(static_bytes)
		FROM daily_referer_stats
		WHERE %s AND day_str >= ? AND day_str <= ?%s
		GROUP BY ref_domain ORDER BY SUM(bytes_sent) DESC, SUM(requests) DESC%s`, whereClause, searchClause, limitClause)
	rows, err := e.statsDB.Query(q, args...)
	if err != nil {
		return []model.RefererStat{}
	}
	defer rows.Close()

	// Collect self-hosted site domains so self-referrals are never marked as hotlinkers
	ownDomains := map[string]bool{"localhost": true, "127.0.0.1": true}
	if sites, err := e.ListSites(); err == nil {
		for _, s := range sites {
			ownDomains[strings.ToLower(s.Name)] = true
			for _, d := range s.Domains {
				ownDomains[strings.ToLower(strings.TrimPrefix(d, "*."))] = true
			}
		}
	}

	var list []model.RefererStat
	var totalReq int64
	for rows.Next() {
		var st model.RefererStat
		if rows.Scan(&st.Domain, &st.Requests, &st.BytesSent, &st.StaticRequests, &st.StaticBytes) == nil {
			st.Category = classifyRefererDomain(st.Domain, ownDomains)
			if st.Category == "external" && st.Requests >= 5 && st.StaticBytes > 0 &&
				(float64(st.StaticRequests)/float64(st.Requests) >= 0.7 || float64(st.StaticBytes)/float64(maxInt64(1, st.BytesSent)) >= 0.75) {
				st.IsHotlinkSuspect = true
			}
			if searchLow != "" && !strings.Contains(strings.ToLower(st.Domain), searchLow) {
				continue
			}
			if cat != "" && cat != "all" {
				if cat == "hotlink" {
					if !st.IsHotlinkSuspect {
						continue
					}
				} else if st.Category != cat {
					continue
				}
			}
			totalReq += st.Requests
			list = append(list, st)
			if len(list) >= limit {
				break
			}
		}
	}
	for i := range list {
		if totalReq > 0 {
			list[i].Percentage = float64(list[i].Requests) * 100.0 / float64(totalReq)
		}
	}
	if list == nil {
		list = []model.RefererStat{}
	}
	return list
}

func classifyRefererDomain(dom string, own map[string]bool) string {
	if dom == "" || dom == "(direct)" {
		return "direct"
	}
	if own[dom] {
		return "internal"
	}
	for ownDom := range own {
		if len(ownDom) > 3 && strings.HasSuffix(dom, "."+ownDom) {
			return "internal"
		}
	}
	searchSuffixes := []string{
		"baidu.com", "google.com", "google.com.hk", "bing.com", "cn.bing.com",
		"so.com", "sogou.com", "sm.cn", "toutiao.com", "yahoo.com", "duckduckgo.com", "yandex.ru",
	}
	for _, s := range searchSuffixes {
		if dom == s || strings.HasSuffix(dom, "."+s) {
			return "search"
		}
	}
	socialSuffixes := []string{
		"qq.com", "weixin.qq.com", "weibo.com", "zhihu.com", "bilibili.com",
		"douyin.com", "xiaohongshu.com", "github.com", "v2ex.com", "linux.do", "x.com", "t.co",
	}
	for _, s := range socialSuffixes {
		if dom == s || strings.HasSuffix(dom, "."+s) {
			return "social"
		}
	}
	return "external"
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// ==================== Admin Audit Logs ====================

func (e *Engine) RecordAdminAudit(username, ip, action, detail, status string) {
	if status == "" {
		status = "ok"
	}
	_, _ = e.statsDB.Exec(
		`INSERT INTO admin_audit_logs (ts, username, ip, action, detail, status) VALUES (?,?,?,?,?,?)`,
		time.Now().Unix(), username, ip, action, detail, status,
	)
	// Keep latest 1000 audit logs bounded
	_, _ = e.statsDB.Exec(`DELETE FROM admin_audit_logs WHERE id NOT IN (SELECT id FROM admin_audit_logs ORDER BY id DESC LIMIT 1000)`)
}

func (e *Engine) ListAdminAuditLogs(limit int) []model.AdminAuditEntry {
	if limit <= 0 || limit > 300 {
		limit = 80
	}
	rows, err := e.statsDB.Query(`SELECT id, ts, username, ip, action, detail, status FROM admin_audit_logs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return []model.AdminAuditEntry{}
	}
	defer rows.Close()

	var out []model.AdminAuditEntry
	for rows.Next() {
		var it model.AdminAuditEntry
		if rows.Scan(&it.ID, &it.Timestamp, &it.Username, &it.IP, &it.Action, &it.Detail, &it.Status) == nil {
			out = append(out, it)
		}
	}
	if out == nil {
		out = []model.AdminAuditEntry{}
	}
	return out
}

// ==================== Tiered SSH Recidive Ban Strikes ====================

// NextSSHBanStrike increments an attacker's SSH strike counter and returns progressive ban duration:
// Strike 1 -> 15m (900s), Strike 2 -> 2h (7200s), Strike 3 -> 24h (86400s), Strike 4+ -> 7d (604800s).
func (e *Engine) NextSSHBanStrike(ip string) (int, int64) {
	strikes, duration, err := e.PreviewSSHBanStrike(ip)
	if err != nil {
		return 1, 15 * 60
	}
	_ = saveSSHStrike(e.statsDB, ip, strikes, time.Now().Unix())
	return strikes, duration
}

func (e *Engine) PreviewSSHBanStrike(ip string) (int, int64, error) {
	return e.previewBanStrike(ip, `SELECT strikes, last_ts FROM ssh_offense_history WHERE ip = ?`)
}

func (e *Engine) previewBanStrike(ip, query string) (int, int64, error) {
	var strikes int
	var lastTS int64
	if err := e.statsDB.QueryRow(query, ip).Scan(&strikes, &lastTS); err != nil && err != sql.ErrNoRows {
		return 0, 0, err
	}
	if time.Now().Unix()-lastTS > 7*86400 {
		strikes = 0
	}
	strikes++
	switch strikes {
	case 1:
		return strikes, 15 * 60, nil
	case 2:
		return strikes, 2 * 3600, nil
	case 3:
		return strikes, 24 * 3600, nil
	default:
		return strikes, 7 * 86400, nil
	}
}

func saveSSHStrike(db sqlExecutor, ip string, strikes int, now int64) error {
	_, err := db.Exec(`INSERT INTO ssh_offense_history (ip, strikes, last_ts) VALUES (?,?,?) ON CONFLICT(ip) DO UPDATE SET strikes=excluded.strikes, last_ts=excluded.last_ts`, ip, strikes, now)
	return err
}

// NextAutoBanStrike computes the unified 4-stage progressive auto-ban ladder (15m -> 2h -> 24h -> 7d, never permanent).
func (e *Engine) NextAutoBanStrike(ip string) (int, int64) {
	strikes, duration, err := e.PreviewAutoBanStrike(ip)
	if err != nil {
		return 1, 15 * 60
	}
	_ = saveWebStrike(e.statsDB, ip, strikes, time.Now().Unix())
	return strikes, duration
}

func (e *Engine) PreviewAutoBanStrike(ip string) (int, int64, error) {
	return e.previewBanStrike(ip, `SELECT strikes, last_ts FROM ip_offense_history WHERE ip = ?`)
}

func saveWebStrike(db sqlExecutor, ip string, strikes int, now int64) error {
	_, err := db.Exec(`INSERT INTO ip_offense_history (ip, strikes, last_ts) VALUES (?,?,?) ON CONFLICT(ip) DO UPDATE SET strikes=excluded.strikes, last_ts=excluded.last_ts`, ip, strikes, now)
	return err
}

// ==================== WebShell Findings, Quarantine Vault & File Whitelist ====================

func (e *Engine) SaveWebshellFinding(f model.WebshellFinding) error {
	if f.ID == "" {
		h := sha1.Sum([]byte(f.FilePath))
		f.ID = "ws_" + hex.EncodeToString(h[:6])
	}
	if f.DetectedAt == 0 {
		f.DetectedAt = time.Now().Unix()
	}
	if f.Status == "" {
		f.Status = "active"
	}
	_, err := e.statsDB.Exec(`
		INSERT INTO webshell_findings (id, file_path, rule_name, severity, snippet, sha256, status, quarantine_id, mod_time, size_bytes, detected_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(file_path) DO UPDATE SET
			rule_name=excluded.rule_name, severity=excluded.severity, snippet=excluded.snippet,
			sha256=excluded.sha256, status=excluded.status, quarantine_id=excluded.quarantine_id,
			mod_time=excluded.mod_time, size_bytes=excluded.size_bytes, detected_at=excluded.detected_at`,
		f.ID, f.FilePath, f.RuleName, f.Severity, f.Snippet, f.SHA256, f.Status, f.QuarantineID, f.ModTime, f.SizeBytes, f.DetectedAt,
	)
	return err
}

func (e *Engine) ReplaceWebshellFindings(list []model.WebshellFinding) {
	tx, err := e.statsDB.Begin()
	if err != nil {
		return
	}
	defer tx.Rollback()
	_, _ = tx.Exec(`DELETE FROM webshell_findings WHERE status = 'active'`)
	for _, f := range list {
		if f.ID == "" {
			h := sha1.Sum([]byte(f.FilePath))
			f.ID = "ws_" + hex.EncodeToString(h[:6])
		}
		if f.Status == "" {
			f.Status = "active"
		}
		_, _ = tx.Exec(`
			INSERT INTO webshell_findings (id, file_path, rule_name, severity, snippet, sha256, status, quarantine_id, mod_time, size_bytes, detected_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(file_path) DO UPDATE SET
				rule_name=excluded.rule_name, severity=excluded.severity, snippet=excluded.snippet,
				sha256=excluded.sha256, status=excluded.status, quarantine_id=excluded.quarantine_id,
				mod_time=excluded.mod_time, size_bytes=excluded.size_bytes, detected_at=excluded.detected_at`,
			f.ID, f.FilePath, f.RuleName, f.Severity, f.Snippet, f.SHA256, f.Status, f.QuarantineID, f.ModTime, f.SizeBytes, f.DetectedAt,
		)
	}
	_ = tx.Commit()
}

func (e *Engine) ListWebshellFindings() []model.WebshellFinding {
	rows, err := e.statsDB.Query(`SELECT id, file_path, rule_name, severity, snippet, sha256, status, quarantine_id, mod_time, size_bytes, detected_at FROM webshell_findings ORDER BY detected_at DESC LIMIT 200`)
	if err != nil {
		return []model.WebshellFinding{}
	}
	defer rows.Close()

	var out []model.WebshellFinding
	for rows.Next() {
		var f model.WebshellFinding
		if rows.Scan(&f.ID, &f.FilePath, &f.RuleName, &f.Severity, &f.Snippet, &f.SHA256, &f.Status, &f.QuarantineID, &f.ModTime, &f.SizeBytes, &f.DetectedAt) == nil {
			out = append(out, f)
		}
	}
	if out == nil {
		out = []model.WebshellFinding{}
	}
	return out
}

func (e *Engine) RemoveWebshellFindingByPath(filePath string) {
	_, _ = e.statsDB.Exec(`DELETE FROM webshell_findings WHERE file_path = ?`, filePath)
}

func (e *Engine) SaveQuarantineRecord(rec model.QuarantineRecord) error {
	autoInt := 0
	if rec.AutoAction {
		autoInt = 1
	}
	_, err := e.statsDB.Exec(`
		INSERT INTO quarantine_files (id, orig_path, vault_path, sha256, file_mode, size_bytes, rule_name, severity, snippet, quarantined_at, status, auto_action)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET status=excluded.status, quarantined_at=excluded.quarantined_at`,
		rec.ID, rec.OrigPath, rec.VaultPath, rec.SHA256, rec.FileMode, rec.SizeBytes, rec.RuleName, rec.Severity, rec.Snippet, rec.QuarantinedAt, rec.Status, autoInt,
	)
	return err
}

func (e *Engine) GetQuarantineRecord(id string) (*model.QuarantineRecord, bool) {
	var rec model.QuarantineRecord
	var autoInt int
	err := e.statsDB.QueryRow(`SELECT id, orig_path, vault_path, sha256, file_mode, size_bytes, rule_name, severity, snippet, quarantined_at, status, auto_action FROM quarantine_files WHERE id = ?`, id).
		Scan(&rec.ID, &rec.OrigPath, &rec.VaultPath, &rec.SHA256, &rec.FileMode, &rec.SizeBytes, &rec.RuleName, &rec.Severity, &rec.Snippet, &rec.QuarantinedAt, &rec.Status, &autoInt)
	if err != nil {
		return nil, false
	}
	rec.AutoAction = autoInt == 1
	return &rec, true
}

func (e *Engine) UpdateQuarantineStatus(id, status string) error {
	_, err := e.statsDB.Exec(`UPDATE quarantine_files SET status = ? WHERE id = ?`, status, id)
	return err
}

func (e *Engine) DeleteQuarantineRecord(id string) error {
	_, err := e.statsDB.Exec(`DELETE FROM quarantine_files WHERE id = ?`, id)
	return err
}

func (e *Engine) HasQuarantinedFiles() (bool, error) {
	var exists bool
	err := e.statsDB.QueryRow(`SELECT EXISTS(SELECT 1 FROM quarantine_files WHERE status = 'quarantined')`).Scan(&exists)
	return exists, err
}

func (e *Engine) ListQuarantineRecords() []model.QuarantineRecord {
	rows, err := e.statsDB.Query(`SELECT id, orig_path, vault_path, sha256, file_mode, size_bytes, rule_name, severity, snippet, quarantined_at, status, auto_action FROM quarantine_files ORDER BY quarantined_at DESC LIMIT 200`)
	if err != nil {
		return []model.QuarantineRecord{}
	}
	defer rows.Close()
	var out []model.QuarantineRecord
	for rows.Next() {
		var rec model.QuarantineRecord
		var autoInt int
		if rows.Scan(&rec.ID, &rec.OrigPath, &rec.VaultPath, &rec.SHA256, &rec.FileMode, &rec.SizeBytes, &rec.RuleName, &rec.Severity, &rec.Snippet, &rec.QuarantinedAt, &rec.Status, &autoInt) == nil {
			rec.AutoAction = autoInt == 1
			out = append(out, rec)
		}
	}
	if out == nil {
		out = []model.QuarantineRecord{}
	}
	return out
}

func (e *Engine) TotalQuarantineBytes() int64 {
	var total int64
	_ = e.statsDB.QueryRow(`SELECT COALESCE(SUM(size_bytes), 0) FROM quarantine_files WHERE status = 'quarantined'`).Scan(&total)
	return total
}

func (e *Engine) AddFileWhitelist(matchType, value, remark string) (*model.FileWhitelistEntry, error) {
	matchType = strings.ToLower(strings.TrimSpace(matchType))
	if matchType != "sha256" {
		matchType = "path"
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, fmt.Errorf("白名单值不能为空")
	}
	h := sha1.Sum([]byte(matchType + ":" + value))
	entry := model.FileWhitelistEntry{
		ID:        "fwl_" + hex.EncodeToString(h[:6]),
		MatchType: matchType,
		Value:     value,
		Remark:    strings.TrimSpace(remark),
		CreatedAt: time.Now().Unix(),
	}
	_, err := e.statsDB.Exec(`INSERT INTO webshell_whitelist (id, match_type, value, remark, created_at) VALUES (?,?,?,?,?) ON CONFLICT(value) DO UPDATE SET remark=excluded.remark`,
		entry.ID, entry.MatchType, entry.Value, entry.Remark, entry.CreatedAt)
	if err != nil {
		return nil, err
	}
	if matchType == "path" {
		e.RemoveWebshellFindingByPath(value)
	}
	return &entry, nil
}

func (e *Engine) RemoveFileWhitelist(id string) error {
	_, err := e.statsDB.Exec(`DELETE FROM webshell_whitelist WHERE id = ? OR value = ?`, id, id)
	return err
}

func (e *Engine) ListFileWhitelist() []model.FileWhitelistEntry {
	rows, err := e.statsDB.Query(`SELECT id, match_type, value, remark, created_at FROM webshell_whitelist ORDER BY created_at DESC LIMIT 200`)
	if err != nil {
		return []model.FileWhitelistEntry{}
	}
	defer rows.Close()
	var out []model.FileWhitelistEntry
	for rows.Next() {
		var it model.FileWhitelistEntry
		if rows.Scan(&it.ID, &it.MatchType, &it.Value, &it.Remark, &it.CreatedAt) == nil {
			out = append(out, it)
		}
	}
	if out == nil {
		out = []model.FileWhitelistEntry{}
	}
	return out
}

func (e *Engine) IsFileWhitelisted(cleanPath, sha256Hex string) bool {
	var cnt int
	if cleanPath != "" {
		_ = e.statsDB.QueryRow(`SELECT COUNT(1) FROM webshell_whitelist WHERE match_type = 'path' AND value = ?`, cleanPath).Scan(&cnt)
		if cnt > 0 {
			return true
		}
	}
	if sha256Hex != "" {
		_ = e.statsDB.QueryRow(`SELECT COUNT(1) FROM webshell_whitelist WHERE match_type = 'sha256' AND value = ?`, sha256Hex).Scan(&cnt)
		if cnt > 0 {
			return true
		}
	}
	return false
}

// ==================== Ban History Full-Lifecycle Ledger ====================

func (e *Engine) SaveBan(block model.BlockedIP, rec model.BanHistoryRecord) error {
	if rec.IP == "" {
		return nil
	}
	if rec.CreatedAt <= 0 {
		rec.CreatedAt = time.Now().Unix()
	}
	if rec.SourceType == "" {
		rec.SourceType = "manual"
	}
	if rec.Status == "" {
		rec.Status = "active"
	}
	tx, err := e.statsDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := saveBlockedIP(tx, block); err != nil {
		return err
	}
	if rec.StrikeCount > 0 {
		writeStrike := saveWebStrike
		if block.SiteID == "ssh_jail" {
			writeStrike = saveSSHStrike
		}
		if err := writeStrike(tx, rec.IP, rec.StrikeCount, rec.CreatedAt); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`
		UPDATE ban_history SET status = 'replaced', unblocked_at = ?, unblock_note = '已更新封禁'
		WHERE ip = ? AND status = 'active'`, rec.CreatedAt, rec.IP); err != nil {
		return err
	}
	_, err = tx.Exec(`
		INSERT INTO ban_history (
			ip, country, province, city, isp, source_type, reason, site_id, backend,
			strike_count, created_at, expires_at, unblocked_at, status, unblock_note
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		rec.IP, rec.Country, rec.Province, rec.City, rec.ISP,
		rec.SourceType, rec.Reason, rec.SiteID, rec.Backend,
		rec.StrikeCount, rec.CreatedAt, rec.ExpiresAt, rec.UnblockedAt, rec.Status, rec.UnblockNote,
	)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (e *Engine) CloseBanHistory(ip, status, note string) error {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return nil
	}
	if status == "" {
		status = "manual_unblock"
	}
	tx, err := e.statsDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM blocked_ips WHERE ip = ?`, ip); err != nil {
		return err
	}
	_, err = tx.Exec(`
		UPDATE ban_history SET status = ?, unblocked_at = ?, unblock_note = ?
		WHERE ip = ? AND status = 'active'`,
		status, time.Now().Unix(), note, ip,
	)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (e *Engine) ResetIPOffenseHistory(ip string) error {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return nil
	}
	tx, err := e.statsDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM ip_offense_history WHERE ip = ?`, ip); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM ssh_offense_history WHERE ip = ?`, ip); err != nil {
		return err
	}
	return tx.Commit()
}

func (e *Engine) QueryBanHistory(status, sourceType, location, searchIP string, page, pageSize int) ([]model.BanHistoryRecord, int64, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 || pageSize > 200 {
		pageSize = 50
	}
	where, args := banHistoryWhere(status, sourceType, location, searchIP)
	var total int64
	if err := e.statsDB.QueryRow("SELECT COUNT(*) FROM ban_history WHERE "+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, pageSize, int64(page-1)*int64(pageSize))
	rows, err := e.queryBanHistoryRows(where, " LIMIT ? OFFSET ?", args)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []model.BanHistoryRecord{}
	for rows.Next() {
		item, err := scanBanHistory(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, item)
	}
	return out, total, rows.Err()
}

func banHistoryWhere(status, sourceType, location, searchIP string) (string, []any) {
	var conds []string
	var args []any
	if st := strings.TrimSpace(status); st != "" && st != "all" {
		conds = append(conds, "status = ?")
		args = append(args, st)
	}
	if src := strings.TrimSpace(sourceType); src != "" && src != "all" {
		conds = append(conds, "source_type = ?")
		args = append(args, src)
	}
	if loc := strings.TrimSpace(location); loc != "" {
		conds = append(conds, "(country LIKE ? OR province LIKE ? OR city LIKE ? OR isp LIKE ?)")
		pat := "%" + loc + "%"
		args = append(args, pat, pat, pat, pat)
	}
	if q := strings.TrimSpace(searchIP); q != "" {
		conds = append(conds, "(ip LIKE ? OR reason LIKE ?)")
		pat := "%" + q + "%"
		args = append(args, pat, pat)
	}
	where := "1=1"
	if len(conds) > 0 {
		where = strings.Join(conds, " AND ")
	}

	return where, args
}

func (e *Engine) queryBanHistoryRows(where, pagination string, args []any) (*sql.Rows, error) {
	return e.statsDB.Query(fmt.Sprintf(`
		SELECT id, ip, country, province, city, isp, source_type, reason, site_id, backend,
		       strike_count, created_at, expires_at, unblocked_at, status, unblock_note,
		       (SELECT COUNT(*) FROM ban_history b2 WHERE b2.ip = ban_history.ip) AS total_ban_count
		FROM ban_history WHERE %s ORDER BY created_at DESC, id DESC%s`, where, pagination), args...)
}

func scanBanHistory(rows *sql.Rows) (model.BanHistoryRecord, error) {
	var r model.BanHistoryRecord
	err := rows.Scan(&r.ID, &r.IP, &r.Country, &r.Province, &r.City, &r.ISP,
		&r.SourceType, &r.Reason, &r.SiteID, &r.Backend,
		&r.StrikeCount, &r.CreatedAt, &r.ExpiresAt, &r.UnblockedAt, &r.Status, &r.UnblockNote, &r.TotalBanCount)
	return r, err
}

func (e *Engine) ExportBanHistoryCSV(w io.Writer, status, sourceType, location, searchIP string) error {
	where, args := banHistoryWhere(status, sourceType, location, searchIP)
	rows, err := e.queryBanHistoryRows(where, "", args)
	if err != nil {
		return err
	}
	defer rows.Close()
	if _, err := w.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil { // UTF-8 BOM for Excel
		return err
	}
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"ID", "封禁IP", "国家", "省份", "城市", "运营商", "来源类型", "封禁原因", "执行驱动", "阶梯次数", "累计封禁次数", "封禁时间", "预计到期", "解封时间", "历史记录状态", "解封说明"})

	safeCell := func(s string) string {
		if trimmed := strings.TrimLeft(s, " \t\r\n"); trimmed != "" && strings.ContainsRune("=+-@", rune(trimmed[0])) {
			return "'" + s
		}
		return s
	}
	fmtTS := func(ts int64) string {
		if ts <= 0 {
			return "-"
		}
		return time.Unix(ts, 0).Format("2006-01-02 15:04:05")
	}

	for rows.Next() {
		r, err := scanBanHistory(rows)
		if err != nil {
			return err
		}
		if err := cw.Write([]string{
			strconv.FormatInt(r.ID, 10),
			safeCell(r.IP),
			safeCell(r.Country),
			safeCell(r.Province),
			safeCell(r.City),
			safeCell(r.ISP),
			safeCell(r.SourceType),
			safeCell(r.Reason),
			safeCell(r.Backend),
			strconv.Itoa(r.StrikeCount),
			strconv.Itoa(r.TotalBanCount),
			fmtTS(r.CreatedAt),
			fmtTS(r.ExpiresAt),
			fmtTS(r.UnblockedAt),
			safeCell(r.Status),
			safeCell(r.UnblockNote),
		}); err != nil {
			return err
		}
	}
	cw.Flush()
	if err := rows.Err(); err != nil {
		return err
	}
	return cw.Error()
}
