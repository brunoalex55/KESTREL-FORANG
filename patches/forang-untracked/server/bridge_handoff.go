package server

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// bridgeHandoffReq is the payload posted by artex-bridge when a Kestrel task
// has at least one live foothold. The task is always created paused: the
// operator must press Resume, so nothing executes without approval.
type bridgeHandoffReq struct {
	KestrelTaskID    int64                `json:"kestrel_task_id"`
	Name             string               `json:"name"`
	Description      string               `json:"description"`
	Goal             string               `json:"goal"`
	Scope            []bridgeHandoffScope `json:"scope"`
	SessionTargetIDs []int64              `json:"session_target_ids"`
	FindingIDs       []int64              `json:"finding_ids"`
	Context          map[string]any       `json:"context"`
}

type bridgeHandoffScope struct {
	Kind   string `json:"kind"`
	Domain string `json:"domain"`
	Value  string `json:"value"`
}

// bridgeRequestAuthorized accepts only loopback requests carrying the shared
// bridge token. The endpoint is exempt from JWT auth in requireAuth, so this
// check is the authentication boundary.
func bridgeRequestAuthorized(r *http.Request) bool {
	token := strings.TrimSpace(os.Getenv("ARTEX_BRIDGE_TOKEN"))
	if token == "" {
		return false
	}
	got := strings.TrimSpace(r.Header.Get("X-Bridge-Token"))
	if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (s *Server) bridgeHandoff(w http.ResponseWriter, r *http.Request) {
	if !bridgeRequestAuthorized(r) {
		writeErr(w, 401, "bridge not authorized")
		return
	}
	var req bridgeHandoffReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.KestrelTaskID <= 0 || strings.TrimSpace(req.Goal) == "" {
		writeErr(w, 400, "kestrel_task_id and goal are required")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		req.Name = fmt.Sprintf("[Kestrel #%d] handoff", req.KestrelTaskID)
	}
	if strings.TrimSpace(req.Description) == "" {
		req.Description = req.Name
	}
	reason := fmt.Sprintf("Handoff from Kestrel task #%d", req.KestrelTaskID)
	link := func(taskID int64) {
		if len(req.SessionTargetIDs) > 0 {
			_, _ = s.m.PG().Exec(`UPDATE webshell_targets SET task_id=$1, updated_at=now()
				WHERE id = ANY($2::bigint[]) AND task_id IS NULL`, taskID, req.SessionTargetIDs)
		}
		if len(req.FindingIDs) > 0 {
			_, _ = s.m.PG().Exec(`UPDATE findings SET task_id=$1
				WHERE id = ANY($2::bigint[]) AND task_id IS NULL`, taskID, req.FindingIDs)
		}
	}

	// Idempotency: a task may already exist for this Kestrel task. New
	// footholds/findings are still linked to it.
	var existing int64
	if err := s.m.PG().QueryRow(`SELECT COALESCE(target_id,0) FROM bridge_imports
		WHERE source='kestrel.task' AND source_id=$1`, req.KestrelTaskID).Scan(&existing); err == nil && existing > 0 {
		link(existing)
		bridgeApplyScopeWith(s, existing, req.Scope, reason)
		writeJSON(w, 200, map[string]any{"task_id": existing, "status": "paused", "created": false})
		return
	}

	// Inherit the platform default LLM profile (kept in sync from Kestrel).
	var llmID int64
	_ = s.m.PG().QueryRow(`SELECT id FROM llm_profiles WHERE is_default ORDER BY id LIMIT 1`).Scan(&llmID)
	if llmID == 0 {
		_ = s.m.PG().QueryRow(`SELECT id FROM llm_profiles ORDER BY priority, id LIMIT 1`).Scan(&llmID)
	}
	var profiles []int64
	if llmID > 0 {
		profiles = []int64{llmID}
	}
	coverage := true
	prev := s.m.ActiveTask()
	t, err := s.m.CreateTaskWithOptions(req.Description, req.Goal, db.TaskCreateOptions{
		Name:                 strings.TrimSpace(req.Name),
		LLMProfileIDs:        profiles,
		TimeoutSeconds:       0,
		PlanHeartbeatSeconds: 600,
		CoverageEnabled:      &coverage,
	})
	if err != nil {
		writeErr(w, 500, "create handoff task: "+err.Error())
		return
	}
	if prev != nil {
		_ = s.m.SetActive(prev.ID)
	}

	// Pause before any loop starts: create -> pause -> run. The loops come up
	// idle, so the planner/workers cannot act until the operator resumes.
	s.engine.Pause(t.ID, agent.AbortPausedByUser)
	if err := s.m.ApplyTaskPause(t.ID); err != nil {
		writeErr(w, 500, "pause handoff task: "+err.Error())
		return
	}
	s.engine.Run(s.ctx, t)

	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	bridgeApplyScopeWith(s, taskID, req.Scope, reason)
	link(taskID)

	// Handoff context as a confirmed fact in the exploration graph, so the
	// planner sees where the foothold came from and what was already proven.
	payload, _ := json.Marshal(map[string]any{
		"summary":         fmt.Sprintf("Handoff from Kestrel task #%d — awaiting operator approval", req.KestrelTaskID),
		"kestrel_task_id": req.KestrelTaskID,
		"handoff":         req.Context,
	})
	if _, err := s.m.PG().Exec(`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
		VALUES($1,'fact',$2,0,'confirmed','system')`, t.ExpID, string(payload)); err != nil {
		// Non-fatal: the task and its goal already carry the context.
		writeJSON(w, 200, map[string]any{
			"task_id": t.ID, "status": "paused", "created": true,
			"warning": "context fact not stored: " + err.Error(),
		})
		return
	}

	meta, _ := json.Marshal(map[string]any{
		"event":           "handoff_pending",
		"kestrel_task_id": req.KestrelTaskID,
		"session_count":   len(req.SessionTargetIDs),
		"finding_count":   len(req.FindingIDs),
	})
	_, _ = s.m.PG().Exec(`INSERT INTO activity(exploration_id,worker,kind,summary,detail,metadata)
		VALUES($1,'bridge','handoff',$2,$3,$4)`,
		t.ExpID,
		fmt.Sprintf("Imported from Kestrel task #%d — paused, waiting for operator approval", req.KestrelTaskID),
		fmt.Sprintf("%d foothold(s), %d finding(s) linked. Press Resume to start.", len(req.SessionTargetIDs), len(req.FindingIDs)),
		string(meta))

	_, _ = s.m.PG().Exec(`INSERT INTO bridge_imports(source,source_id,target_id)
		VALUES('kestrel.task',$1,$2)
		ON CONFLICT (source,source_id) DO UPDATE
		SET target_id=EXCLUDED.target_id, updated_at=now()`, req.KestrelTaskID, t.ID)

	writeJSON(w, 201, map[string]any{"task_id": t.ID, "status": "paused", "created": true})
}

func bridgeApplyScopeWith(s *Server, taskID int64, scope []bridgeHandoffScope, reason string) {
	for _, sc := range scope {
		kind := strings.TrimSpace(sc.Kind)
		domain := strings.TrimSpace(sc.Domain)
		value := strings.TrimSpace(sc.Value)
		switch kind {
		case "root_domain", "subdomain":
			if domain == "" {
				continue
			}
			_, _ = s.m.PG().Exec(`INSERT INTO task_scope(task_id,kind,domain,source,reason)
				VALUES($1,$2,$3,'manual',$4)
				ON CONFLICT DO NOTHING`, taskID, kind, domain, reason)
		case "ip", "cidr":
			if value == "" {
				continue
			}
			if kind == "ip" && !strings.Contains(value, "/") {
				value += "/32"
			}
			_, _ = s.m.PG().Exec(`INSERT INTO task_scope(task_id,kind,net,source,reason)
				VALUES($1,$2,$3::cidr,'manual',$4)
				ON CONFLICT DO NOTHING`, taskID, kind, value, reason)
		}
	}
}
