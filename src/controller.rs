//! Zero-config dual-signal bottleneck-capture state machine (shadow mode only).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkMode {
    Free,
    Locked,
}

impl LinkMode {
    pub fn as_str(self) -> &'static str {
        match self {
            LinkMode::Free => "FREE",
            LinkMode::Locked => "LOCKED",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct DirectionInput {
    pub rate_mbps: f64,
    pub delay_delta_ms: Option<f64>,
    pub has_local_qdisc: bool,
    pub local_backlog_bytes: u32,
    pub local_drops_delta: u32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DirectionDecision {
    pub mode: LinkMode,
    pub cap_mbps: Option<f64>,
    pub peak_mbps: f64,
    pub reason: &'static str,
}

#[derive(Debug, Clone)]
pub struct ShadowController {
    mode: LinkMode,
    cap_mbps: Option<f64>,
    peak_mbps: f64,
    cooldown: u32,
    idle_ticks: u32,
    cong_delta_ms: f64,
    clear_delta_ms: f64,
    load_floor_mbps: f64,
    capture_factor: f64,
    cut_factor: f64,
    ramp_factor: f64,
    min_cap_mbps: f64,
    cooldown_ticks: u32,
    idle_relax_ticks: u32,
}

impl Default for ShadowController {
    fn default() -> Self {
        Self {
            mode: LinkMode::Free,
            cap_mbps: None,
            peak_mbps: 0.0,
            cooldown: 0,
            idle_ticks: 0,
            cong_delta_ms: 15.0,
            clear_delta_ms: 8.0,
            load_floor_mbps: 2.0,
            capture_factor: 0.88,
            cut_factor: 0.85,
            ramp_factor: 1.03,
            min_cap_mbps: 2.0,
            cooldown_ticks: 4,
            idle_relax_ticks: 40,
        }
    }
}

impl ShadowController {
    pub fn step(&mut self, inp: DirectionInput) -> DirectionDecision {
        if inp.rate_mbps > self.peak_mbps {
            self.peak_mbps = inp.rate_mbps;
        }
        if self.cooldown > 0 {
            self.cooldown -= 1;
        }

        let delta = inp.delay_delta_ms;
        let congested = delta.is_some_and(|d| d >= self.cong_delta_ms);
        let calm = delta.is_some_and(|d| d <= self.clear_delta_ms);
        let local_busy = inp.has_local_qdisc && (inp.local_backlog_bytes > 4096 || inp.local_drops_delta > 0);
        let active = inp.rate_mbps >= self.load_floor_mbps;

        if !active {
            self.idle_ticks = self.idle_ticks.saturating_add(1);
            let reason = if self.mode == LinkMode::Locked && self.idle_ticks >= self.idle_relax_ticks {
                if let Some(cap) = self.cap_mbps {
                    let target = (self.peak_mbps * 1.1).max(cap);
                    let next = cap * 1.05;
                    if next >= target {
                        self.mode = LinkMode::Free;
                        self.cap_mbps = None;
                        "relax_to_free"
                    } else {
                        self.cap_mbps = Some(next);
                        "relax_idle"
                    }
                } else {
                    self.mode = LinkMode::Free;
                    "idle"
                }
            } else {
                "idle"
            };
            return self.decision(reason);
        }

        self.idle_ticks = 0;

        if congested {
            if local_busy {
                return self.decision("hold_local_queue");
            }
            if self.cooldown > 0 {
                return self.decision("cooldown");
            }
            let reason = match self.mode {
                LinkMode::Free => {
                    let captured = (inp.rate_mbps * self.capture_factor).max(self.min_cap_mbps);
                    self.mode = LinkMode::Locked;
                    self.cap_mbps = Some(captured);
                    "capture_isp_bloat"
                }
                LinkMode::Locked => {
                    let cur = self.cap_mbps.unwrap_or(inp.rate_mbps);
                    let next = (cur.min(inp.rate_mbps) * self.cut_factor).max(self.min_cap_mbps);
                    self.cap_mbps = Some(next);
                    "cut_isp_bloat"
                }
            };
            self.cooldown = self.cooldown_ticks;
            return self.decision(reason);
        }

        if self.mode == LinkMode::Locked && calm {
            if let Some(cap) = self.cap_mbps {
                if inp.rate_mbps >= cap * 0.80 && self.cooldown == 0 {
                    self.cap_mbps = Some((cap * self.ramp_factor).max(self.min_cap_mbps));
                    self.cooldown = self.cooldown_ticks;
                    return self.decision("ramp_clean_sat");
                }
            }
            return self.decision("locked_ok");
        }

        self.decision(if self.mode == LinkMode::Free { "free_ok" } else { "locked_hold" })
    }

    fn decision(&self, reason: &'static str) -> DirectionDecision {
        DirectionDecision {
            mode: self.mode,
            cap_mbps: self.cap_mbps,
            peak_mbps: self.peak_mbps,
            reason,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captures_bottleneck_without_manual_bandwidth() {
        let mut c = ShadowController::default();
        // Low load with spike -> ignored
        let d0 = c.step(DirectionInput {
            rate_mbps: 0.8,
            delay_delta_ms: Some(40.0),
            has_local_qdisc: false,
            local_backlog_bytes: 0,
            local_drops_delta: 0,
        });
        assert_eq!(d0.mode, LinkMode::Free);
        assert_eq!(d0.reason, "idle");

        // Saturated load with ISP bloat and empty local queue -> captures 88% of 60 Mbps = 52.8 Mbps
        let d1 = c.step(DirectionInput {
            rate_mbps: 60.0,
            delay_delta_ms: Some(30.0),
            has_local_qdisc: true,
            local_backlog_bytes: 0,
            local_drops_delta: 0,
        });
        assert_eq!(d1.mode, LinkMode::Locked);
        assert_eq!(d1.reason, "capture_isp_bloat");
        assert!((d1.cap_mbps.unwrap() - 52.8).abs() < 1e-6);

        // Next tick local queue is busy -> do NOT cut!
        let d2 = c.step(DirectionInput {
            rate_mbps: 52.0,
            delay_delta_ms: Some(20.0),
            has_local_qdisc: true,
            local_backlog_bytes: 12_000,
            local_drops_delta: 1,
        });
        assert_eq!(d2.reason, "hold_local_queue");
        assert!((d2.cap_mbps.unwrap() - 52.8).abs() < 1e-6);
    }

    #[test]
    fn ramps_when_clean_and_saturated_and_relaxes_when_idle() {
        let mut c = ShadowController::default();
        let d1 = c.step(DirectionInput {
            rate_mbps: 50.0,
            delay_delta_ms: Some(25.0),
            has_local_qdisc: false,
            local_backlog_bytes: 0,
            local_drops_delta: 0,
        });
        let cap0 = d1.cap_mbps.unwrap();
        // After 3 cooldown ticks (4th step decrements cooldown to 0), clean saturation ramps up.
        let mut ramped = false;
        let mut last = d1;
        for _ in 0..4 {
            last = c.step(DirectionInput {
                rate_mbps: 42.0,
                delay_delta_ms: Some(2.0),
                has_local_qdisc: false,
                local_backlog_bytes: 0,
                local_drops_delta: 0,
            });
            if last.reason == "ramp_clean_sat" {
                ramped = true;
            }
        }
        assert!(ramped);
        assert!(last.cap_mbps.unwrap() > cap0);

        // Sustained idle relaxes cap back toward peak/FREE instead of staying stuck low.
        let mut relaxed = false;
        for _ in 0..60 {
            let d = c.step(DirectionInput {
                rate_mbps: 0.2,
                delay_delta_ms: Some(0.0),
                has_local_qdisc: false,
                local_backlog_bytes: 0,
                local_drops_delta: 0,
            });
            if d.reason == "relax_idle" || d.reason == "relax_to_free" {
                relaxed = true;
            }
        }
        assert!(relaxed);
    }
}
