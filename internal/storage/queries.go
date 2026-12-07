package storage

import (
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"trace-panel/internal/enricher"
	"trace-panel/internal/model"
)

// ==================== Sites & Checkpoints ====================

func (e *Engine) SaveSite(s model.Site) error {
	if s.NodeID == "" {
		s.NodeID = "local"
	}
	s.UpdatedAt = time.Now().Unix()
	if s.CreatedAt == 0 {
		s.CreatedAt = s.UpdatedAt
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	_, err = e.statsDB.Exec(`INSERT INTO sites(id, node_id, payload, updated_at) VALUES(?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET node_id=excluded.node_id, payload=excluded.payload, updated_at=excluded.updated_at`,
		s.ID, s.NodeID, string(b), s.UpdatedAt)
	return err
}

func (e *Engine) DeleteSite(siteID string, purgeData bool) error {
	if _, err := e.statsDB.Exec(`DELETE FROM sites WHERE id = ?`, siteID); err != nil {
		return err
	}
	_, _ = e.statsDB.Exec(`DELETE FROM file_checkpoints WHERE site_id = ?`, siteID)
	if purgeData {
		for _, tbl := range []string{"hourly_stats", "daily_stats", "daily_ip_stats", "daily_uri_stats", "daily_spider_stats", "hourly_spider_stats", "daily_client_stats"} {
			_, _ = e.statsDB.Exec(fmt.Sprintf(`DELETE FROM %s WHERE site_id = ?`, tbl), siteID)
		}
	}
	return nil
}

func (e *Engine) ListSites() ([]model.Site, error) {
	rows, err := e.statsDB.Query(`SELECT payload FROM sites ORDER BY updated_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.Site
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err == nil {
			var s model.Site
			if json.Unmarshal([]byte(raw), &s) == nil {
				out = append(out, s)
			}
		}
	}
	return out, nil
}

func (e *Engine) GetSite(siteID string) (*model.Site, bool) {
	var raw string
	err := e.statsDB.QueryRow(`SELECT payload FROM sites WHERE id = ?`, siteID).Scan(&raw)
	if err != nil {
		return nil, false
	}
	var s model.Site
	if json.Unmarshal([]byte(raw), &s) != nil {
		return nil, false
	}
	return &s, true
}

// SyncGlobalFilterToAllSites resets all sites to inherit or copy the global FilterRule in one click.
func (e *Engine) SyncGlobalFilterToAllSites() error {
	sites, err := e.ListSites()
	if err != nil {
		return err
	}
	globalRule := e.GetSettings().GlobalFilter
	for _, s := range sites {
		ruleCopy := globalRule
		s.UseCustomFilter = false
		s.CustomFilter = &ruleCopy
		s.Enabled = globalRule.MonitorEnabled
		if err := e.SaveSite(s); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) GetCheckpoint(siteID, filePath string) (inode string, offset int64, ok bool) {
	err := e.statsDB.QueryRow(`SELECT inode, offset FROM file_checkpoints WHERE site_id = ? AND file_path = ?`, siteID, filePath).Scan(&inode, &offset)
	if err != nil {
		return "", 0, false
	}
	return inode, offset, true
}

func (e *Engine) SaveCheckpoint(siteID, filePath, inode string, offset int64) {
	_, _ = e.statsDB.Exec(`INSERT INTO file_checkpoints(site_id, file_path, inode, offset, updated_at) VALUES(?,?,?,?,?)
		ON CONFLICT(site_id, file_path) DO UPDATE SET inode=excluded.inode, offset=excluded.offset, updated_at=excluded.updated_at`,
		siteID, filePath, inode, offset, time.Now().Unix())
}

// ==================== Overview & Site Metrics ====================

func buildSiteWhere(nodeID, siteID string) (string, []any) {
	var clauses []string
	var args []any
	if nodeID != "" && nodeID != "all" {
		clauses = append(clauses, "node_id = ?")
		args = append(args, nodeID)
	}
	if siteID != "" && siteID != "all" {
		clauses = append(clauses, siteHistoryPredicate)
		args = append(args, siteID, siteID)
	}
	if len(clauses) == 0 {
		return "1=1", nil
	}
	return strings.Join(clauses, " AND "), args
}

const siteHistoryPredicate = "(site_id = ? OR site_id IN (SELECT old_id FROM site_history_aliases WHERE site_id = ?))"

func dayRangeStrings(startTS, endTS int64) (string, string) {
	return time.Unix(startTS, 0).Format("20060102"), time.Unix(endTS, 0).Format("20060102")
}

// ListSitesWithStats enriches each site with metrics over [startTS, endTS] + live QPS/BPS.
func (e *Engine) ListSitesWithStats(nodeID string, startTS, endTS int64) ([]model.Site, error) {
	sites, err := e.ListSites()
	if err != nil {
		return nil, err
	}
	startDay, endDay := dayRangeStrings(startTS, endTS)

	type aggRow struct {
		req, pv, uv, ipCnt, bytes, e4, e5, sp int64
		latSum                                float64
	}
	bySite := make(map[string]aggRow)

	rows, err := e.statsDB.Query(`
		SELECT COALESCE(a.site_id, d.site_id) AS current_id, COALESCE(SUM(requests),0), COALESCE(SUM(pv),0), COALESCE(SUM(uv),0),
		       COALESCE(SUM(bytes_sent),0), COALESCE(SUM(s4xx),0), COALESCE(SUM(s5xx),0),
		       COALESCE(SUM(spider_count),0), COALESCE(SUM(latency_sum_ms),0)
		FROM daily_stats d LEFT JOIN site_history_aliases a ON a.old_id = d.site_id
		WHERE day_str >= ? AND day_str <= ?
		GROUP BY current_id`, startDay, endDay)
	if err == nil {
		for rows.Next() {
			var sid string
			var r aggRow
			if rows.Scan(&sid, &r.req, &r.pv, &r.uv, &r.bytes, &r.e4, &r.e5, &r.sp, &r.latSum) == nil {
				bySite[sid] = r
			}
		}
		rows.Close()
	}

	// Exact distinct IP per site over date range
	ipRows, err := e.statsDB.Query(`
		SELECT COALESCE(a.site_id, d.site_id) AS current_id, COUNT(DISTINCT ip)
		FROM daily_ip_stats d LEFT JOIN site_history_aliases a ON a.old_id = d.site_id
		WHERE day_str >= ? AND day_str <= ?
		GROUP BY current_id`, startDay, endDay)
	if err == nil {
		for ipRows.Next() {
			var sid string
			var cnt int64
			if ipRows.Scan(&sid, &cnt) == nil {
				r := bySite[sid]
				r.ipCnt = cnt
				bySite[sid] = r
			}
		}
		ipRows.Close()
	}

	var filtered []model.Site
	for _, s := range sites {
		if nodeID != "" && nodeID != "all" && s.NodeID != nodeID {
			continue
		}
		if r, ok := bySite[s.ID]; ok {
			s.Requests = r.req
			s.PV = r.pv
			s.UV = r.uv
			s.IPCount = r.ipCnt
			s.BytesSent = r.bytes
			s.Error4xx = r.e4
			s.Error5xx = r.e5
			s.SpiderCount = r.sp
			if r.req > 0 {
				s.AvgLatencyMs = r.latSum / float64(r.req)
			}
		}
		s.RealtimeQPS, s.RealtimeBPS = e.GetRealtimeRate(s.ID)
		filtered = append(filtered, s)
	}
	return filtered, nil
}

// GetOverview computes Dashboard KPIs, comparison period deltas, trend series, status codes, and top geo.
func (e *Engine) GetOverview(nodeID, siteID string, startTS, endTS int64, includePrev bool) (*model.OverviewStats, error) {
	if endTS <= startTS {
		endTS = time.Now().Unix()
		startTS = endTS - 86400
	}
	whereClause, baseArgs := buildSiteWhere(nodeID, siteID)
	spanSec := endTS - startTS
	useHourly := spanSec <= 4*86400

	res := &model.OverviewStats{
		StatusBreakdown: make(map[string]int64),
	}

	queryTotals := func(sTS, eTS int64) (req, pv, uv, ipCnt, bytes, s2, s3, s4, s5, sp int64, latSum float64) {
		sDay, eDay := dayRangeStrings(sTS, eTS)
		if spanSec <= 2*86400 {
			hStart := (sTS / 3600) * 3600
			hEnd := (eTS / 3600) * 3600
			q := fmt.Sprintf(`SELECT COALESCE(SUM(requests),0), COALESCE(SUM(pv),0), COALESCE(SUM(uv),0),
				COALESCE(SUM(bytes_sent),0), COALESCE(SUM(s2xx),0), COALESCE(SUM(s3xx),0),
				COALESCE(SUM(s4xx),0), COALESCE(SUM(s5xx),0), COALESCE(SUM(spider_count),0), COALESCE(SUM(latency_sum_ms),0)
				FROM hourly_stats WHERE %s AND hour_ts >= ? AND hour_ts <= ?`, whereClause)
			args := append(append([]any{}, baseArgs...), hStart, hEnd)
			_ = e.statsDB.QueryRow(q, args...).Scan(&req, &pv, &uv, &bytes, &s2, &s3, &s4, &s5, &sp, &latSum)
		} else {
			q := fmt.Sprintf(`SELECT COALESCE(SUM(requests),0), COALESCE(SUM(pv),0), COALESCE(SUM(uv),0),
				COALESCE(SUM(bytes_sent),0), COALESCE(SUM(s2xx),0), COALESCE(SUM(s3xx),0),
				COALESCE(SUM(s4xx),0), COALESCE(SUM(s5xx),0), COALESCE(SUM(spider_count),0), COALESCE(SUM(latency_sum_ms),0)
				FROM daily_stats WHERE %s AND day_str >= ? AND day_str <= ?`, whereClause)
			args := append(append([]any{}, baseArgs...), sDay, eDay)
			_ = e.statsDB.QueryRow(q, args...).Scan(&req, &pv, &uv, &bytes, &s2, &s3, &s4, &s5, &sp, &latSum)
		}
		ipQ := fmt.Sprintf(`SELECT COUNT(DISTINCT ip) FROM daily_ip_stats WHERE %s AND day_str >= ? AND day_str <= ?`, whereClause)
		ipArgs := append(append([]any{}, baseArgs...), sDay, eDay)
		_ = e.statsDB.QueryRow(ipQ, ipArgs...).Scan(&ipCnt)
		return
	}

	req, pv, uv, ipCnt, bytes, s2, s3, s4, s5, sp, latSum := queryTotals(startTS, endTS)
	res.Requests = req
	res.PV = pv
	res.UV = uv
	res.IPCount = ipCnt
	res.BytesSent = bytes
	res.Error4xx = s4
	res.Error5xx = s5
	res.SpiderRequests = sp
	if req > 0 {
		res.AvgLatencyMs = latSum / float64(req)
	}
	res.StatusBreakdown["2xx"] = s2
	res.StatusBreakdown["3xx"] = s3
	res.StatusBreakdown["4xx"] = s4
	res.StatusBreakdown["5xx"] = s5
	res.RealtimeQPS, res.RealtimeBPS = e.GetRealtimeRate(siteID)

	// Previous period comparison
	if includePrev {
		prevEnd := startTS - 1
		prevStart := prevEnd - spanSec
		pReq, pPV, pUV, pIP, pBytes, _, _, _, _, _, _ := queryTotals(prevStart, prevEnd)
		res.PrevRequests = pReq
		res.PrevPV = pPV
		res.PrevUV = pUV
		res.PrevIPCount = pIP
		res.PrevBytesSent = pBytes
		res.PrevTrend = e.queryTrendSeries(whereClause, baseArgs, prevStart, prevEnd, useHourly)
	}

	res.Trend = e.queryTrendSeries(whereClause, baseArgs, startTS, endTS, useHourly)
	res.TopProvinces = e.GetGeoStats(nodeID, siteID, startTS, endTS, "province", 15)
	res.TopCountries = e.GetGeoStats(nodeID, siteID, startTS, endTS, "country", 15)
	return res, nil
}

func (e *Engine) queryTrendSeries(whereClause string, baseArgs []any, startTS, endTS int64, hourly bool) []model.TrendPoint {
	if hourly {
		hStart := (startTS / 3600) * 3600
		hEnd := (endTS / 3600) * 3600
		q := fmt.Sprintf(`SELECT hour_ts, SUM(requests), SUM(pv), SUM(uv), SUM(ip_count), SUM(bytes_sent),
			SUM(s4xx), SUM(s5xx), SUM(spider_count), SUM(latency_sum_ms)
			FROM hourly_stats WHERE %s AND hour_ts >= ? AND hour_ts <= ?
			GROUP BY hour_ts ORDER BY hour_ts ASC`, whereClause)
		args := append(append([]any{}, baseArgs...), hStart, hEnd)
		rows, err := e.statsDB.Query(q, args...)
		byHour := make(map[int64]model.TrendPoint)
		if err == nil {
			for rows.Next() {
				var hts int64
				var pt model.TrendPoint
				var latSum float64
				if rows.Scan(&hts, &pt.Requests, &pt.PV, &pt.UV, &pt.IPCount, &pt.BytesSent, &pt.Error4xx, &pt.Error5xx, &pt.SpiderCount, &latSum) == nil {
					if pt.Requests > 0 {
						pt.AvgLatencyMs = latSum / float64(pt.Requests)
					}
					byHour[hts] = pt
				}
			}
			rows.Close()
		}
		var out []model.TrendPoint
		spanHours := (hEnd - hStart) / 3600
		if spanHours > 120 {
			spanHours = 120
		}
		for ts := hStart; ts <= hEnd; ts += 3600 {
			pt := byHour[ts]
			if spanHours <= 24 {
				pt.TimeBucket = time.Unix(ts, 0).Format("15:00")
			} else {
				pt.TimeBucket = time.Unix(ts, 0).Format("01-02 15:00")
			}
			out = append(out, pt)
		}
		return out
	}

	sDay, eDay := dayRangeStrings(startTS, endTS)
	q := fmt.Sprintf(`SELECT day_str, SUM(requests), SUM(pv), SUM(uv), SUM(ip_count), SUM(bytes_sent),
		SUM(s4xx), SUM(s5xx), SUM(spider_count), SUM(latency_sum_ms)
		FROM daily_stats WHERE %s AND day_str >= ? AND day_str <= ?
		GROUP BY day_str ORDER BY day_str ASC`, whereClause)
	args := append(append([]any{}, baseArgs...), sDay, eDay)
	rows, err := e.statsDB.Query(q, args...)
	byDay := make(map[string]model.TrendPoint)
	if err == nil {
		for rows.Next() {
			var d string
			var pt model.TrendPoint
			var latSum float64
			if rows.Scan(&d, &pt.Requests, &pt.PV, &pt.UV, &pt.IPCount, &pt.BytesSent, &pt.Error4xx, &pt.Error5xx, &pt.SpiderCount, &latSum) == nil {
				if pt.Requests > 0 {
					pt.AvgLatencyMs = latSum / float64(pt.Requests)
				}
				byDay[d] = pt
			}
		}
		rows.Close()
	}

	var out []model.TrendPoint
	cur := time.Unix(startTS, 0)
	endT := time.Unix(endTS, 0)
	for !cur.After(endT) {
		key := cur.Format("20060102")
		pt := byDay[key]
		pt.TimeBucket = cur.Format("01-02")
		out = append(out, pt)
		cur = cur.AddDate(0, 0, 1)
	}
	return out
}

// ==================== Spider SEO Analytics ====================

func (e *Engine) GetSpiderStats(nodeID, siteID string, startTS, endTS int64) ([]model.SpiderStat, map[string][]int64, []string) {
	whereClause, baseArgs := buildSiteWhere(nodeID, siteID)
	sDay, eDay := dayRangeStrings(startTS, endTS)

	q := fmt.Sprintf(`SELECT spider_name, MAX(spider_label), SUM(requests),
		COALESCE(SUM(verified_requests),0), COALESCE(SUM(fake_requests),0),
		SUM(bytes_sent), SUM(s2xx), SUM(s3xx), SUM(s4xx), SUM(s5xx)
		FROM daily_spider_stats WHERE %s AND day_str >= ? AND day_str <= ?
		GROUP BY spider_name ORDER BY SUM(requests) DESC`, whereClause)
	args := append(append([]any{}, baseArgs...), sDay, eDay)
	rows, err := e.statsDB.Query(q, args...)
	var list []model.SpiderStat
	var total int64
	if err == nil {
		for rows.Next() {
			var st model.SpiderStat
			if rows.Scan(&st.SpiderName, &st.SpiderLabel, &st.Requests, &st.VerifiedRequests, &st.FakeRequests, &st.BytesSent, &st.Status2xx, &st.Status3xx, &st.Status4xx, &st.Status5xx) == nil {
				if st.VerifiedRequests == 0 && st.FakeRequests == 0 {
					st.VerifiedRequests = st.Requests
				}
				total += st.Requests
				list = append(list, st)
			}
		}
		rows.Close()
	}
	for i := range list {
		if total > 0 {
			list[i].Percentage = float64(list[i].Requests) * 100.0 / float64(total)
		}
	}

	// Build spider time-series breakdown
	var buckets []string
	series := make(map[string][]int64)
	if endTS-startTS <= 2*86400 {
		hStart := (startTS / 3600) * 3600
		hEnd := (endTS / 3600) * 3600
		idxMap := make(map[int64]int)
		for ts := hStart; ts <= hEnd; ts += 3600 {
			idxMap[ts] = len(buckets)
			buckets = append(buckets, time.Unix(ts, 0).Format("15:00"))
		}
		hq := fmt.Sprintf(`SELECT hour_ts, spider_name, SUM(requests) FROM hourly_spider_stats
			WHERE %s AND hour_ts >= ? AND hour_ts <= ? GROUP BY hour_ts, spider_name`, whereClause)
		hArgs := append(append([]any{}, baseArgs...), hStart, hEnd)
		if hRows, err := e.statsDB.Query(hq, hArgs...); err == nil {
			for hRows.Next() {
				var hts, cnt int64
				var name string
				if hRows.Scan(&hts, &name, &cnt) == nil {
					if idx, ok := idxMap[hts]; ok {
						if series[name] == nil {
							series[name] = make([]int64, len(buckets))
						}
						series[name][idx] = cnt
					}
				}
			}
			hRows.Close()
		}
	} else {
		idxMap := make(map[string]int)
		cur := time.Unix(startTS, 0)
		endT := time.Unix(endTS, 0)
		for !cur.After(endT) {
			k := cur.Format("20060102")
			idxMap[k] = len(buckets)
			buckets = append(buckets, cur.Format("01-02"))
			cur = cur.AddDate(0, 0, 1)
		}
		dq := fmt.Sprintf(`SELECT day_str, spider_name, SUM(requests) FROM daily_spider_stats
			WHERE %s AND day_str >= ? AND day_str <= ? GROUP BY day_str, spider_name`, whereClause)
		dArgs := append(append([]any{}, baseArgs...), sDay, eDay)
		if dRows, err := e.statsDB.Query(dq, dArgs...); err == nil {
			for dRows.Next() {
				var d, name string
				var cnt int64
				if dRows.Scan(&d, &name, &cnt) == nil {
					if idx, ok := idxMap[d]; ok {
						if series[name] == nil {
							series[name] = make([]int64, len(buckets))
						}
						series[name][idx] = cnt
					}
				}
			}
			dRows.Close()
		}
	}

	return list, series, buckets
}

// ==================== Client Profile Analytics ====================

func (e *Engine) GetClientStats(nodeID, siteID string, startTS, endTS int64) map[string][]model.ClientStat {
	whereClause, baseArgs := buildSiteWhere(nodeID, siteID)
	sDay, eDay := dayRangeStrings(startTS, endTS)

	out := map[string][]model.ClientStat{
		"device":  {},
		"os":      {},
		"browser": {},
	}
	totals := make(map[string]int64)

	q := fmt.Sprintf(`SELECT category, name, SUM(requests) FROM daily_client_stats
		WHERE %s AND day_str >= ? AND day_str <= ?
		GROUP BY category, name ORDER BY SUM(requests) DESC`, whereClause)
	args := append(append([]any{}, baseArgs...), sDay, eDay)
	if rows, err := e.statsDB.Query(q, args...); err == nil {
		for rows.Next() {
			var cs model.ClientStat
			if rows.Scan(&cs.Category, &cs.Name, &cs.Requests) == nil {
				totals[cs.Category] += cs.Requests
				out[cs.Category] = append(out[cs.Category], cs)
			}
		}
		rows.Close()
	}

	for cat, slice := range out {
		tot := totals[cat]
		for i := range slice {
			if tot > 0 {
				slice[i].Percentage = float64(slice[i].Requests) * 100.0 / float64(tot)
			}
		}
		out[cat] = slice
	}
	return out
}

// ==================== IP & Geographic Analytics ====================

const nonLocalIP = "trace_is_local_ip(ip) = 0 AND country NOT IN ('本地网络','内网','本机巡检') AND province != '内网IP'"

func (e *Engine) GetGeoStats(nodeID, siteID string, startTS, endTS int64, dimension string, limit int) []model.GeoStat {
	return e.GetGeoStatsWithLocal(nodeID, siteID, startTS, endTS, dimension, limit, false)
}

func (e *Engine) GetGeoStatsWithLocal(nodeID, siteID string, startTS, endTS int64, dimension string, limit int, showLocal bool) []model.GeoStat {
	whereClause, baseArgs := buildSiteWhere(nodeID, siteID)
	sDay, eDay := dayRangeStrings(startTS, endTS)

	col := "province"
	extraWhere := " AND country = '中国' AND province != '' AND province != '内网IP'"
	switch dimension {
	case "country":
		col = "country"
		extraWhere = " AND country != ''"
	case "isp":
		col = "isp"
		extraWhere = " AND isp != ''"
	case "city":
		col = "city"
		extraWhere = " AND city != ''"
	}
	if !showLocal && e.GetSettings().GlobalFilter.IsHideLocalTraffic() {
		extraWhere += " AND " + nonLocalIP
	}
	if limit <= 0 {
		limit = 20
	}

	q := fmt.Sprintf(`SELECT %s, SUM(requests), COUNT(DISTINCT ip), SUM(bytes_sent)
		FROM daily_ip_stats WHERE %s AND day_str >= ? AND day_str <= ? %s
		GROUP BY %s ORDER BY SUM(requests) DESC LIMIT ?`,
		col, whereClause, extraWhere, col)
	args := append(append([]any{}, baseArgs...), sDay, eDay, limit)
	rows, err := e.statsDB.Query(q, args...)
	var out []model.GeoStat
	var total int64
	if err == nil {
		for rows.Next() {
			var gs model.GeoStat
			if rows.Scan(&gs.Name, &gs.Requests, &gs.IPCount, &gs.BytesSent) == nil {
				total += gs.Requests
				out = append(out, gs)
			}
		}
		rows.Close()
	}
	for i := range out {
		if total > 0 {
			out[i].Percentage = float64(out[i].Requests) * 100.0 / float64(total)
		}
	}
	return out
}

func (e *Engine) GetTopIPs(nodeID, siteID string, startTS, endTS int64, sortBy string, searchIP string, limit int) []model.IPStat {
	return e.GetTopIPsFiltered(nodeID, siteID, startTS, endTS, model.IPQueryFilter{
		SortBy:   sortBy,
		SearchIP: searchIP,
		Limit:    limit,
	})
}

func (e *Engine) GetTopIPsFiltered(nodeID, siteID string, startTS, endTS int64, f model.IPQueryFilter) []model.IPStat {
	whereClause, baseArgs := buildSiteWhere(nodeID, siteID)
	sDay, eDay := dayRangeStrings(startTS, endTS)
	limit := f.Limit
	if limit <= 0 {
		limit = e.GetSettings().GlobalFilter.TopRankingLimit
		if limit <= 0 {
			limit = 100
		}
	}

	orderCol := "SUM(requests) DESC"
	switch f.SortBy {
	case "bytes":
		orderCol = "SUM(bytes_sent) DESC"
	case "errors":
		orderCol = "SUM(error_count) DESC"
	}

	hideLocal := !f.ShowLocal && e.GetSettings().GlobalFilter.IsHideLocalTraffic()

	var extraConds []string
	args := append([]any{}, baseArgs...)
	args = append(args, sDay, eDay)
	if strings.TrimSpace(f.SearchIP) != "" {
		extraConds = append(extraConds, "ip LIKE ?")
		args = append(args, "%"+strings.TrimSpace(f.SearchIP)+"%")
	}
	if loc := strings.TrimSpace(f.Location); loc != "" {
		extraConds = append(extraConds, "(country LIKE ? OR province LIKE ? OR city LIKE ?)")
		pat := "%" + loc + "%"
		args = append(args, pat, pat, pat)
	}
	if isp := strings.TrimSpace(f.ISP); isp != "" {
		extraConds = append(extraConds, "isp LIKE ?")
		args = append(args, "%"+isp+"%")
	}
	switch strings.ToLower(strings.TrimSpace(f.Role)) {
	case "spider":
		extraConds = append(extraConds, "spider_name != ''")
	case "human":
		extraConds = append(extraConds, "spider_name = ''")
	case "blocked":
		extraConds = append(extraConds, "ip IN (SELECT ip FROM blocked_ips WHERE site_id != 'ssh_jail' AND (expires_at = 0 OR expires_at > ?))")
		args = append(args, time.Now().Unix())
	}
	if hideLocal {
		extraConds = append(extraConds, nonLocalIP)
	}

	extraSQL := ""
	if len(extraConds) > 0 {
		extraSQL = " AND " + strings.Join(extraConds, " AND ")
	}
	args = append(args, limit)

	q := fmt.Sprintf(`SELECT ip, MAX(country), MAX(province), MAX(city), MAX(isp), MAX(spider_name),
		SUM(requests), SUM(pv), SUM(bytes_sent), SUM(error_count), MAX(last_seen)
		FROM daily_ip_stats WHERE %s AND day_str >= ? AND day_str <= ? %s
		GROUP BY ip ORDER BY %s LIMIT ?`, whereClause, extraSQL, orderCol)

	blockedSet := e.GetBlockedIPSet()
	rows, err := e.statsDB.Query(q, args...)
	var list []model.IPStat
	var total int64
	if err == nil {
		for rows.Next() {
			var item model.IPStat
			if rows.Scan(&item.IP, &item.Country, &item.Province, &item.City, &item.ISP, &item.SpiderName,
				&item.Requests, &item.PV, &item.BytesSent, &item.ErrorCount, &item.LastSeen) == nil {
				item.IsLocalSelf = enricher.IsLocalOrSelfTraffic(item.IP, "") || item.Country == "本地网络" || item.Province == "内网IP"
				item.IsBlocked = blockedSet[item.IP]
				total += item.Requests
				list = append(list, item)
			}
		}
		rows.Close()
	}
	if list == nil {
		list = []model.IPStat{}
	}
	for i := range list {
		if total > 0 {
			list[i].Percentage = float64(list[i].Requests) * 100.0 / float64(total)
		}
	}
	return list
}

// ==================== URI Hotspot & Latency Diagnostics ====================

func (e *Engine) GetTopURIs(nodeID, siteID string, startTS, endTS int64, sortBy string, search string, limit int) []model.URIStat {
	return e.GetTopURIsFiltered(nodeID, siteID, startTS, endTS, sortBy, search, "all", limit)
}

func (e *Engine) GetTopURIsFiltered(nodeID, siteID string, startTS, endTS int64, sortBy, search, filterMode string, limit int) []model.URIStat {
	whereClause, baseArgs := buildSiteWhere(nodeID, siteID)
	sDay, eDay := dayRangeStrings(startTS, endTS)
	if limit <= 0 {
		limit = e.GetSettings().GlobalFilter.TopRankingLimit
		if limit <= 0 {
			limit = 100
		}
	}

	orderCol := "SUM(requests) DESC"
	extraCond := ""
	havingClause := ""
	switch sortBy {
	case "bytes":
		orderCol = "SUM(bytes_sent) DESC"
	case "latency":
		orderCol = "(SUM(latency_sum_ms) / MAX(1, SUM(requests))) DESC"
	case "errors":
		orderCol = "(SUM(error_4xx) + SUM(error_5xx)) DESC"
		extraCond = " AND (error_4xx > 0 OR error_5xx > 0)"
	case "5xx":
		orderCol = "SUM(error_5xx) DESC"
		extraCond = " AND error_5xx > 0"
	}

	switch strings.ToLower(strings.TrimSpace(filterMode)) {
	case "errors":
		havingClause = " HAVING (SUM(error_4xx) + SUM(error_5xx)) > 0"
	case "slow":
		havingClause = " HAVING SUM(latency_sum_ms) > 200.0 * SUM(requests)"
	}

	args := append([]any{}, baseArgs...)
	args = append(args, sDay, eDay)
	if search != "" {
		extraCond += " AND uri LIKE ?"
		args = append(args, "%"+search+"%")
	}
	args = append(args, limit)

	q := fmt.Sprintf(`SELECT uri, SUM(requests), SUM(pv), SUM(bytes_sent), SUM(error_4xx), SUM(error_5xx),
		SUM(latency_sum_ms), MAX(max_latency_ms)
		FROM daily_uri_stats WHERE %s AND day_str >= ? AND day_str <= ? %s
		GROUP BY uri %s ORDER BY %s LIMIT ?`, whereClause, extraCond, havingClause, orderCol)

	rows, err := e.statsDB.Query(q, args...)
	var out []model.URIStat
	var total int64
	if err == nil {
		for rows.Next() {
			var u model.URIStat
			var latSum float64
			if rows.Scan(&u.URI, &u.Requests, &u.PV, &u.BytesSent, &u.Error4xx, &u.Error5xx, &latSum, &u.MaxLatencyMs) == nil {
				if u.Requests > 0 {
					u.AvgLatencyMs = latSum / float64(u.Requests)
				}
				total += u.Requests
				out = append(out, u)
			}
		}
		rows.Close()
	}
	for i := range out {
		if total > 0 {
			out[i].Percentage = float64(out[i].Requests) * 100.0 / float64(total)
		}
	}
	return out
}

// ==================== Multi-Condition Raw Log Search & CSV Export ====================

func (e *Engine) listShardDaysBetween(startTS, endTS int64) []string {
	sDay, eDay := dayRangeStrings(startTS, endTS)
	entries, err := os.ReadDir(e.logsDir)
	if err != nil {
		return nil
	}
	var days []string
	for _, de := range entries {
		name := de.Name()
		if strings.HasPrefix(name, "logs_") && strings.HasSuffix(name, ".db") && len(name) == 16 {
			day := name[5:13]
			if day >= sDay && day <= eDay {
				days = append(days, day)
			}
		}
	}
	// Newest shard first so pagination returns latest logs immediately
	sort.Sort(sort.Reverse(sort.StringSlice(days)))
	return days
}

func (e *Engine) buildRawLogWhere(f model.LogQueryFilter, hideLocal bool) (string, []any) {
	var conds []string
	var args []any

	if f.StartTime > 0 {
		conds = append(conds, "ts >= ?")
		args = append(args, f.StartTime)
	}
	if f.EndTime > 0 {
		conds = append(conds, "ts <= ?")
		args = append(args, f.EndTime)
	}
	if f.NodeID != "" && f.NodeID != "all" {
		conds = append(conds, "node_id = ?")
		args = append(args, f.NodeID)
	}
	if f.SiteID != "" && f.SiteID != "all" {
		ids := []any{f.SiteID}
		if rows, err := e.statsDB.Query(`SELECT old_id FROM site_history_aliases WHERE site_id = ?`, f.SiteID); err == nil {
			for rows.Next() {
				var id string
				if rows.Scan(&id) == nil {
					ids = append(ids, id)
				}
			}
			rows.Close()
		}
		conds = append(conds, "site_id IN (?"+strings.Repeat(",?", len(ids)-1)+")")
		args = append(args, ids...)
	}
	if f.IP != "" {
		if strings.Contains(f.IP, ".") && !strings.Contains(f.IP, "*") {
			conds = append(conds, "(ip = ? OR ip LIKE ?)")
			args = append(args, f.IP, f.IP+"%")
		} else {
			conds = append(conds, "ip LIKE ?")
			args = append(args, "%"+strings.ReplaceAll(f.IP, "*", "%")+"%")
		}
	}
	if f.Method != "" && f.Method != "ALL" {
		conds = append(conds, "method = ?")
		args = append(args, strings.ToUpper(f.Method))
	}
	if f.Status != "" && f.Status != "all" {
		switch strings.ToLower(f.Status) {
		case "2xx":
			conds = append(conds, "status >= 200 AND status < 300")
		case "3xx":
			conds = append(conds, "status >= 300 AND status < 400")
		case "4xx":
			conds = append(conds, "status >= 400 AND status < 500")
		case "5xx":
			conds = append(conds, "status >= 500 AND status < 600")
		case "err", "error":
			conds = append(conds, "status >= 400")
		default:
			if code, err := strconv.Atoi(f.Status); err == nil {
				conds = append(conds, "status = ?")
				args = append(args, code)
			}
		}
	}
	if f.URIKeyword != "" {
		conds = append(conds, "uri LIKE ?")
		args = append(args, "%"+f.URIKeyword+"%")
	}
	if f.Domain != "" {
		conds = append(conds, "host LIKE ?")
		args = append(args, "%"+f.Domain+"%")
	}
	if f.Spider != "" && f.Spider != "all" {
		if f.Spider == "any_spider" {
			conds = append(conds, "spider != ''")
		} else if f.Spider == "human" {
			conds = append(conds, "spider = '' AND device != 'Bot'")
		} else {
			conds = append(conds, "spider = ?")
			args = append(args, f.Spider)
		}
	}
	if f.UAKeyword != "" {
		conds = append(conds, "ua LIKE ?")
		args = append(args, "%"+f.UAKeyword+"%")
	}
	if f.Referer != "" {
		conds = append(conds, "referer LIKE ?")
		args = append(args, "%"+f.Referer+"%")
	}
	if f.MinLatencyMs > 0 {
		conds = append(conds, "rt_ms >= ?")
		args = append(args, f.MinLatencyMs)
	}
	if f.OnlyPostBody {
		conds = append(conds, "has_post = 1")
	}
	if loc := strings.TrimSpace(f.Location); loc != "" {
		pat := "%" + loc + "%"
		conds = append(conds, "(country LIKE ? OR province LIKE ? OR city LIKE ? OR isp LIKE ?)")
		args = append(args, pat, pat, pat, pat)
	}
	if hideLocal && !f.ShowLocal {
		conds = append(conds, nonLocalIP, "ua NOT LIKE '%TraceHealthMonitor%'")
	}

	if len(conds) == 0 {
		return "1=1", nil
	}
	return strings.Join(conds, " AND "), args
}

func (e *Engine) QueryRawLogs(f model.LogQueryFilter) (items []model.LogEntry, total int64, err error) {
	if f.EndTime <= 0 {
		f.EndTime = time.Now().Unix() + 60
	}
	if f.StartTime <= 0 {
		f.StartTime = f.EndTime - 86400
	}
	if f.Page <= 0 {
		f.Page = 1
	}
	if f.PageSize <= 0 || f.PageSize > 200 {
		f.PageSize = 50
	}

	days := e.listShardDaysBetween(f.StartTime, f.EndTime)
	if len(days) == 0 {
		return []model.LogEntry{}, 0, nil
	}

	siteNames := make(map[string]string)
	if sites, err := e.ListSites(); err == nil {
		for _, s := range sites {
			siteNames[s.ID] = s.Name
		}
	}

	whereSQL, baseArgs := e.buildRawLogWhere(f, e.GetSettings().GlobalFilter.IsHideLocalTraffic())
	skip := int64(f.Page-1) * int64(f.PageSize)
	needed := int64(f.PageSize)

	for _, day := range days {
		db, openErr := e.getShardDB(day)
		if openErr != nil {
			continue
		}
		var shardCount int64
		countSQL := fmt.Sprintf(`SELECT COUNT(*) FROM access_logs WHERE %s`, whereSQL)
		if err := db.QueryRow(countSQL, baseArgs...).Scan(&shardCount); err != nil || shardCount == 0 {
			continue
		}
		total += shardCount

		if needed <= 0 {
			continue
		}
		if skip >= shardCount {
			skip -= shardCount
			continue
		}

		querySQL := fmt.Sprintf(`SELECT id, node_id, site_id, ts, ts_ms, ip, port, xff, direct_ip,
			host, method, uri, proto, status, bytes, rt_ms, referer, ua, post_zstd, has_post,
			country, province, city, isp, spider, spider_label, device, os, browser, is_pv
			FROM access_logs WHERE %s ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`, whereSQL)
		qArgs := append(append([]any{}, baseArgs...), needed, skip)
		rows, qErr := db.Query(querySQL, qArgs...)
		if qErr != nil {
			continue
		}
		for rows.Next() {
			ent := e.scanRawLogRow(rows, siteNames)
			items = append(items, ent)
			needed--
		}
		rows.Close()
		skip = 0
	}

	if items == nil {
		items = []model.LogEntry{}
	}
	return items, total, nil
}

func (e *Engine) scanRawLogRow(rows *sql.Rows, siteNames map[string]string) model.LogEntry {
	var ent model.LogEntry
	var postBlob []byte
	var hasPost, isPV int
	_ = rows.Scan(
		&ent.ID, &ent.NodeID, &ent.SiteID, &ent.Timestamp, &ent.TimestampMs,
		&ent.RemoteIP, &ent.RemotePort, &ent.XForwardedFor, &ent.DirectIP,
		&ent.Host, &ent.Method, &ent.URI, &ent.Protocol, &ent.Status, &ent.BytesSent,
		&ent.RequestTimeMs, &ent.Referer, &ent.UserAgent, &postBlob, &hasPost,
		&ent.Country, &ent.Province, &ent.City, &ent.ISP,
		&ent.SpiderName, &ent.SpiderLabel, &ent.DeviceType, &ent.OS, &ent.Browser, &isPV,
	)
	ent.SiteName = siteNames[ent.SiteID]
	ent.HasPostBody = hasPost == 1
	ent.IsPV = isPV == 1
	ent.IsLocalSelf = enricher.IsLocalOrSelfTraffic(ent.RemoteIP, ent.UserAgent) || ent.Country == "本地网络" || ent.Province == "内网IP"
	if len(postBlob) > 0 && e.zstdDec != nil {
		if plain, err := e.zstdDec.DecodeAll(postBlob, nil); err == nil {
			ent.PostBody = string(plain)
		}
	}
	return ent
}

// ExportLogsCSV streams filtered logs directly into CSV writer (capped at maxRows for safety).
func (e *Engine) ExportLogsCSV(w io.Writer, f model.LogQueryFilter, maxRows int) error {
	if maxRows <= 0 {
		maxRows = 50000
	}
	// Write UTF-8 BOM for Excel compatibility
	_, _ = w.Write([]byte{0xEF, 0xBB, 0xBF})
	cw := csv.NewWriter(w)
	defer cw.Flush()

	_ = cw.Write([]string{
		"时间", "站点", "真实IP", "客户端端口", "转发IP链(XFF)", "归属地", "运营商",
		"方法", "状态码", "响应耗时(ms)", "流量(Bytes)", "域名", "请求URL",
		"蜘蛛/设备", "操作系统", "浏览器", "来源(Referer)", "User-Agent", "POST请求原文",
	})

	if f.EndTime <= 0 {
		f.EndTime = time.Now().Unix() + 60
	}
	if f.StartTime <= 0 {
		f.StartTime = f.EndTime - 86400
	}
	days := e.listShardDaysBetween(f.StartTime, f.EndTime)
	siteNames := make(map[string]string)
	if sites, err := e.ListSites(); err == nil {
		for _, s := range sites {
			siteNames[s.ID] = s.Name
		}
	}

	whereSQL, baseArgs := e.buildRawLogWhere(f, e.GetSettings().GlobalFilter.IsHideLocalTraffic())
	written := 0

	for _, day := range days {
		if written >= maxRows {
			break
		}
		db, err := e.getShardDB(day)
		if err != nil {
			continue
		}
		rem := maxRows - written
		q := fmt.Sprintf(`SELECT id, node_id, site_id, ts, ts_ms, ip, port, xff, direct_ip,
			host, method, uri, proto, status, bytes, rt_ms, referer, ua, post_zstd, has_post,
			country, province, city, isp, spider, spider_label, device, os, browser, is_pv
			FROM access_logs WHERE %s ORDER BY ts DESC, id DESC LIMIT ?`, whereSQL)
		args := append(append([]any{}, baseArgs...), rem)
		rows, err := db.Query(q, args...)
		if err != nil {
			continue
		}
		for rows.Next() {
			ent := e.scanRawLogRow(rows, siteNames)
			loc := strings.TrimSpace(ent.Country + " " + ent.Province + " " + ent.City)
			devTag := ent.DeviceType
			if ent.SpiderLabel != "" {
				devTag = ent.SpiderLabel
			}
			safeCSV := func(s string) string {
				if len(s) > 0 && (s[0] == '=' || s[0] == '+' || s[0] == '-' || s[0] == '@' || s[0] == '\t' || s[0] == '\r') {
					return "'" + s
				}
				return s
			}
			_ = cw.Write([]string{
				time.Unix(ent.Timestamp, 0).Format("2006-01-02 15:04:05"),
				safeCSV(ent.SiteName),
				ent.RemoteIP,
				strconv.Itoa(ent.RemotePort),
				safeCSV(ent.XForwardedFor),
				safeCSV(loc),
				safeCSV(ent.ISP),
				ent.Method,
				strconv.Itoa(ent.Status),
				fmt.Sprintf("%.2f", ent.RequestTimeMs),
				strconv.FormatInt(ent.BytesSent, 10),
				safeCSV(ent.Host),
				safeCSV(ent.URI),
				safeCSV(devTag),
				safeCSV(ent.OS),
				safeCSV(ent.Browser),
				safeCSV(ent.Referer),
				safeCSV(ent.UserAgent),
				safeCSV(ent.PostBody),
			})
			written++
		}
		rows.Close()
	}
	return nil
}

// ==================== Blocked IPs & Reports Storage ====================

func (e *Engine) SaveBlockedIP(b model.BlockedIP) error {
	return saveBlockedIP(e.statsDB, b)
}

type sqlExecutor interface {
	Exec(query string, args ...any) (sql.Result, error)
}

func saveBlockedIP(db sqlExecutor, b model.BlockedIP) error {
	ports, err := json.Marshal(b.KernelPorts)
	if err != nil {
		return err
	}
	_, err = db.Exec(`INSERT INTO blocked_ips(ip, reason, site_id, backend, created_at, expires_at, created_by, kernel_driver, kernel_ports)
		VALUES(?,?,?,?,?,?,?,?,?)
		ON CONFLICT(ip) DO UPDATE SET reason=excluded.reason, site_id=excluded.site_id, backend=excluded.backend,
		created_at=excluded.created_at, expires_at=excluded.expires_at, created_by=excluded.created_by,
		kernel_driver=excluded.kernel_driver, kernel_ports=excluded.kernel_ports`,
		b.IP, b.Reason, b.SiteID, b.Backend, b.CreatedAt, b.ExpiresAt, b.CreatedBy, b.KernelDriver, string(ports))
	return err
}

func (e *Engine) RemoveBlockedIP(ip string) error {
	_, err := e.statsDB.Exec(`DELETE FROM blocked_ips WHERE ip = ?`, ip)
	return err
}

func (e *Engine) FindBlockedIP(ip string) (model.BlockedIP, error) {
	b, err := scanBlockedIP(e.statsDB.QueryRow(selectBlockedIP+` WHERE ip = ?`, ip))
	if err == sql.ErrNoRows {
		err = nil
	}
	return b, err
}

const selectBlockedIP = `SELECT ip, reason, site_id, backend, created_at, expires_at, created_by, kernel_driver, kernel_ports FROM blocked_ips`

func scanBlockedIP(row interface{ Scan(...any) error }) (model.BlockedIP, error) {
	var b model.BlockedIP
	var ports string
	if err := row.Scan(&b.IP, &b.Reason, &b.SiteID, &b.Backend, &b.CreatedAt, &b.ExpiresAt, &b.CreatedBy, &b.KernelDriver, &ports); err != nil {
		return b, err
	}
	return b, json.Unmarshal([]byte(ports), &b.KernelPorts)
}

func (e *Engine) ListBlockedIPs() ([]model.BlockedIP, error) {
	rows, err := e.statsDB.Query(selectBlockedIP + ` ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []model.BlockedIP
	for rows.Next() {
		b, err := scanBlockedIP(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, b)
	}
	if list == nil {
		list = []model.BlockedIP{}
	}
	return list, rows.Err()
}

func (e *Engine) GetBlockedIPSet() map[string]bool {
	set := make(map[string]bool)
	now := time.Now().Unix()
	rows, err := e.statsDB.Query(`SELECT ip, expires_at FROM blocked_ips WHERE site_id != 'ssh_jail'`)
	if err == nil {
		for rows.Next() {
			var ip string
			var exp int64
			if rows.Scan(&ip, &exp) == nil {
				if exp == 0 || exp > now {
					set[ip] = true
				}
			}
		}
		rows.Close()
	}
	return set
}

func (e *Engine) SaveReport(r model.ReportRecord) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = e.statsDB.Exec(`INSERT INTO reports(id, period_type, period_label, site_id, start_time, end_time, payload, created_at, emailed_at)
		VALUES(?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET payload=excluded.payload, emailed_at=excluded.emailed_at`,
		r.ID, r.PeriodType, r.PeriodLabel, r.SiteID, r.StartTime, r.EndTime, string(b), r.CreatedAt, r.EmailedAt)
	return err
}

func (e *Engine) ListReports(periodType, siteID string) ([]model.ReportRecord, error) {
	var conds []string
	var args []any
	if periodType != "" && periodType != "all" {
		conds = append(conds, "period_type = ?")
		args = append(args, periodType)
	}
	if siteID != "" && siteID != "all" {
		conds = append(conds, siteHistoryPredicate)
		args = append(args, siteID, siteID)
	}
	where := "1=1"
	if len(conds) > 0 {
		where = strings.Join(conds, " AND ")
	}
	rows, err := e.statsDB.Query(fmt.Sprintf(`SELECT payload FROM reports WHERE %s ORDER BY start_time DESC, created_at DESC LIMIT 200`, where), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.ReportRecord
	for rows.Next() {
		var raw string
		if rows.Scan(&raw) == nil {
			var rec model.ReportRecord
			if json.Unmarshal([]byte(raw), &rec) == nil {
				out = append(out, rec)
			}
		}
	}
	if out == nil {
		out = []model.ReportRecord{}
	}
	return out, nil
}

func (e *Engine) GetReport(id string) (*model.ReportRecord, bool) {
	var raw string
	if err := e.statsDB.QueryRow(`SELECT payload FROM reports WHERE id = ?`, id).Scan(&raw); err != nil {
		return nil, false
	}
	var rec model.ReportRecord
	if json.Unmarshal([]byte(raw), &rec) != nil {
		return nil, false
	}
	return &rec, true
}

func (e *Engine) DeleteReport(id string) error {
	_, err := e.statsDB.Exec(`DELETE FROM reports WHERE id = ?`, id)
	return err
}

func (e *Engine) GetStorageMetrics() map[string]any {
	totalDisk, freeDisk, _ := GetDiskUsage(e.dataDir)
	var dbBytes int64
	var shardCount int
	_ = filepath.Walk(e.dataDir, func(_ string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			dbBytes += fi.Size()
			if strings.HasPrefix(fi.Name(), "logs_") && strings.HasSuffix(fi.Name(), ".db") {
				shardCount++
			}
		}
		return nil
	})
	return map[string]any{
		"data_dir":         e.dataDir,
		"panel_db_bytes":   dbBytes,
		"shard_count":      shardCount,
		"disk_total_bytes": totalDisk,
		"disk_free_bytes":  freeDisk,
	}
}
