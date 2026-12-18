package failover

import (
	"encoding/json"
	"math"
	"os"
	"time"

	"github.com/yikkrrtykj/event-ipsec-hub/internal/secureio"
)

const DefaultStateFile = "/var/lib/ipsecvpn/failover-state.json"

// State persists the backup-lock state machine and hub role (#12 primary/backup swap).
type State struct {
	Mode                       string           `json:"mode"`
	ActivePath                 string           `json:"active_path"`
	HubRole                    string           `json:"hub_role,omitempty"` // "primary" (default) | "backup" (#12)
	ConsecutivePrimaryFailures int              `json:"consecutive_primary_failures"`
	PrimaryRecoveredSince      *float64         `json:"primary_recovered_since"`
	SwitchedAt                 *float64         `json:"switched_at"`
	LastReason                 *string          `json:"last_reason"`
	History                    []map[string]any `json:"history"`
}

func DefaultState() State {
	return State{
		Mode:       "PRIMARY_ACTIVE",
		ActivePath: "primary",
		HubRole:    "primary",
		History:    []map[string]any{},
	}
}

func LoadState(path string) (State, error) {
	if path == "" {
		path = DefaultStateFile
	}
	st := DefaultState()
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return st, nil
		}
		return st, err
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return st, err
	}
	if st.Mode == "" {
		st.Mode = "PRIMARY_ACTIVE"
	}
	if st.ActivePath == "" {
		st.ActivePath = "primary"
	}
	if st.HubRole == "" {
		st.HubRole = "primary"
	}
	if st.History == nil {
		st.History = []map[string]any{}
	}
	return st, nil
}

func SaveState(st State, path string) error {
	if path == "" {
		path = DefaultStateFile
	}
	return secureio.WriteJSONAtomic(path, st, 0o700, 0o600)
}

// Controller manages automatic failover to healthy backup with strict manual-confirm failback.
type Controller struct {
	StateFile           string
	FailureThreshold    int
	RecoveryHoldSeconds float64
	State               State
}

func NewController(stateFile string, failureThreshold int, recoveryHoldSeconds float64) (*Controller, error) {
	if stateFile == "" {
		stateFile = DefaultStateFile
	}
	if failureThreshold < 1 {
		failureThreshold = 1
	}
	if recoveryHoldSeconds < 0 {
		recoveryHoldSeconds = 0
	}
	st, err := LoadState(stateFile)
	if err != nil {
		return nil, err
	}
	return &Controller{
		StateFile:           stateFile,
		FailureThreshold:    failureThreshold,
		RecoveryHoldSeconds: recoveryHoldSeconds,
		State:               st,
	}, nil
}

func (c *Controller) recordEvent(event string, now float64, detail map[string]any) {
	if len(c.State.History) >= 50 {
		c.State.History = c.State.History[len(c.State.History)-49:]
	}
	entry := map[string]any{"at": now, "event": event}
	for k, v := range detail {
		entry[k] = v
	}
	c.State.History = append(c.State.History, entry)
}

func (c *Controller) persist() error {
	return SaveState(c.State, c.StateFile)
}

func defaultNow(now float64) float64 {
	if now <= 0 {
		return float64(time.Now().UnixNano()) / 1e9
	}
	return now
}

func evalResp(status, action string, notify bool, st State) map[string]any {
	return map[string]any{"status": status, "action": action, "notify_feishu": notify, "state": st}
}

func opResp(status, action, detail string, st State) map[string]any {
	return map[string]any{"status": status, "action": action, "detail": detail, "state": st}
}

func (c *Controller) Evaluate(primaryHealthy, backupHealthy bool, now float64, reason string) (map[string]any, error) {
	now = defaultNow(now)
	if reason == "" {
		reason = "probe_failure"
	}

	switch c.State.Mode {
	case "PRIMARY_ACTIVE":
		if primaryHealthy {
			if c.State.ConsecutivePrimaryFailures != 0 {
				c.State.ConsecutivePrimaryFailures = 0
				if err := c.persist(); err != nil {
					return nil, err
				}
			}
			return evalResp("PASS", "KEEP_PRIMARY", false, c.State), nil
		}
		c.State.ConsecutivePrimaryFailures++
		if c.State.ConsecutivePrimaryFailures < c.FailureThreshold {
			if err := c.persist(); err != nil {
				return nil, err
			}
			return evalResp("PASS", "DEGRADED_OBSERVING", false, c.State), nil
		}
		if !backupHealthy {
			r := "primary_and_backup_unhealthy"
			c.State.Mode = "MANUAL_STOP"
			c.State.LastReason = &r
			c.recordEvent("MANUAL_STOP", now, map[string]any{"reason": r})
			if err := c.persist(); err != nil {
				return nil, err
			}
			return evalResp("STOP", "ALERT_BOTH_UNHEALTHY", true, c.State), nil
		}
		c.State.Mode = "BACKUP_LOCKED"
		c.State.ActivePath = "backup"
		c.State.SwitchedAt = &now
		c.State.PrimaryRecoveredSince = nil
		c.State.LastReason = &reason
		c.recordEvent("AUTO_FAILOVER_TO_BACKUP", now, map[string]any{"reason": reason})
		if err := c.persist(); err != nil {
			return nil, err
		}
		return evalResp("PASS", "SWITCH_TO_BACKUP", true, c.State), nil

	case "BACKUP_LOCKED", "PRIMARY_RECOVERY_READY":
		if !backupHealthy {
			r := "backup_failed_while_locked"
			c.State.Mode = "MANUAL_STOP"
			c.State.LastReason = &r
			c.recordEvent("MANUAL_STOP", now, map[string]any{"reason": r})
			if err := c.persist(); err != nil {
				return nil, err
			}
			return evalResp("STOP", "ALERT_BACKUP_DEGRADED", true, c.State), nil
		}
		dirty := false
		if primaryHealthy {
			if c.State.PrimaryRecoveredSince == nil {
				t := now
				c.State.PrimaryRecoveredSince = &t
				dirty = true
			}
			if held := now - *c.State.PrimaryRecoveredSince; held >= c.RecoveryHoldSeconds {
				newlyReady := c.State.Mode != "PRIMARY_RECOVERY_READY"
				if newlyReady {
					c.State.Mode = "PRIMARY_RECOVERY_READY"
					c.recordEvent("PRIMARY_RECOVERY_READY", now, map[string]any{
						"held_seconds": math.Round(held*100) / 100,
					})
					dirty = true
				}
				if dirty {
					if err := c.persist(); err != nil {
						return nil, err
					}
				}
				return evalResp("PASS", "WAIT_MANUAL_FAILBACK", newlyReady, c.State), nil
			}
		} else if c.State.PrimaryRecoveredSince != nil || c.State.Mode != "BACKUP_LOCKED" {
			c.State.PrimaryRecoveredSince = nil
			c.State.Mode = "BACKUP_LOCKED"
			dirty = true
		}
		if dirty {
			if err := c.persist(); err != nil {
				return nil, err
			}
		}
		return evalResp("PASS", "KEEP_BACKUP_LOCKED", false, c.State), nil

	default:
		return evalResp("STOP", "MANUAL_INTERVENTION_REQUIRED", false, c.State), nil
	}
}

func (c *Controller) ManualSwitchToBackup(operator string, backupHealthy bool, reason string, now float64) (map[string]any, error) {
	now = defaultNow(now)
	if reason == "" {
		reason = "manual_switch"
	}
	if c.State.Mode == "BACKUP_LOCKED" {
		return opResp("PASS", "NOOP_ALREADY_BACKUP", "Backup path is already locked.", c.State), nil
	}
	if !backupHealthy {
		return opResp("STOP", "REJECT_UNHEALTHY_BACKUP", "Backup path is not healthy; refusing manual switch.", c.State), nil
	}
	c.State.Mode = "BACKUP_LOCKED"
	c.State.ActivePath = "backup"
	c.State.SwitchedAt = &now
	c.State.PrimaryRecoveredSince = nil
	c.State.LastReason = &reason
	c.recordEvent("MANUAL_SWITCH_TO_BACKUP", now, map[string]any{"operator": operator, "reason": reason})
	if err := c.persist(); err != nil {
		return nil, err
	}
	return opResp("PASS", "SWITCH_TO_BACKUP", "Switched to backup and locked by "+operator+".", c.State), nil
}

func (c *Controller) ConfirmFailback(operator string, primaryHealthy, force bool, now float64) (map[string]any, error) {
	now = defaultNow(now)
	if c.State.Mode == "PRIMARY_ACTIVE" {
		return opResp("PASS", "NOOP_ALREADY_PRIMARY", "Primary path is already active.", c.State), nil
	}
	if !primaryHealthy && !force {
		return opResp("STOP", "REJECT_UNHEALTHY_PRIMARY", "Primary path is not verified healthy yet; confirm forced failback only after checking connectivity.", c.State), nil
	}
	if c.State.Mode != "PRIMARY_RECOVERY_READY" && !force {
		return opResp("STOP", "REJECT_HOLD_NOT_MET", "Primary recovery 180s observation window has not completed; confirm forced failback to restore immediately.", c.State), nil
	}
	r := "manual_failback_by_" + operator
	c.State.Mode = "PRIMARY_ACTIVE"
	c.State.ActivePath = "primary"
	c.State.ConsecutivePrimaryFailures = 0
	c.State.PrimaryRecoveredSince = nil
	c.State.LastReason = &r
	c.recordEvent("MANUAL_FAILBACK_TO_PRIMARY", now, map[string]any{"operator": operator, "forced": force})
	if err := c.persist(); err != nil {
		return nil, err
	}
	return opResp("PASS", "SWITCH_TO_PRIMARY", "Manual failback to primary confirmed by "+operator+".", c.State), nil
}

// SetHubRole records whether this self-hosted strongSwan Hub acts as "primary" or "backup" (#12).
func (c *Controller) SetHubRole(role, operator string, now float64) (map[string]any, error) {
	if role != "primary" && role != "backup" {
		return opResp("STOP", "INVALID_HUB_ROLE", "Hub role must be primary or backup.", c.State), nil
	}
	if c.State.HubRole == role {
		return opResp("PASS", "NOOP_HUB_ROLE_UNCHANGED", "Hub role is already "+role+".", c.State), nil
	}
	now = defaultNow(now)
	prev := c.State.HubRole
	c.State.HubRole = role
	c.recordEvent("HUB_ROLE_UPDATED", now, map[string]any{"operator": operator, "from": prev, "to": role})
	if err := c.persist(); err != nil {
		return nil, err
	}
	return opResp("PASS", "HUB_ROLE_SET", "Hub role updated to "+role+".", c.State), nil
}
